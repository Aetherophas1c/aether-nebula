"""Thread-safe SQLite persistence layer for PrivateBrowserManager.

Manages ``groups``, ``nodes``, and ``profiles`` tables inside ``{vault_root}/vault.db``
with WAL journaling, foreign key enforcement, safe additive schema migrations,
and WAL-consistent online SQLite backups.
"""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
import json
from pathlib import Path
import re
import secrets
import sqlite3
import threading
from typing import Any


_NODE_COLUMNS: tuple[str, ...] = (
    "name",
    "raw_uri",
    "protocol",
    "host",
    "port",
    "uuid",
    "flow",
    "sni",
    "public_key",
    "short_id",
    "spider_x",
    "fingerprint",
    "network",
    "security",
    "extra_json",
    "group_id",
    "subscription_id",
    "relay_node_id",
    "chain_socks_json",
    "last_ip",
    "last_country",
    "last_city",
    "last_timezone",
    "last_latency_ms",
    "last_asn",
    "last_isp",
    "last_usage_type",
    "last_is_proxy",
    "last_is_hosting",
    "last_cf_colo",
    "last_ip_risk",
    "last_probe_json",
)

_SUBSCRIPTION_COLUMNS: tuple[str, ...] = (
    "name",
    "url",
    "proxy_port",
    "auto_create_profiles",
    "default_group_id",
    "node_count",
    "upload_bytes",
    "download_bytes",
    "total_bytes",
    "expire_timestamp",
    "last_updated_at",
    "last_error",
)

ALLOWED_BROWSER_BRANDS: tuple[str, ...] = ("chrome", "edge", "opera", "vivaldi")

_PROFILE_COLUMNS: tuple[str, ...] = (
    "code",
    "name",
    "group_id",
    "node_id",
    "local_port",
    "fingerprint_seed",
    "browser_brand",
    "brand_version",
    "platform",
    "cpu_cores",
    "memory_gb",
    "timezone",
    "lang",
    "window_size",
    "screen_resolution",
    "device_scale_factor",
    "color_scheme",
    "refresh_rate",
    "disable_canvas_audio_noise",
    "strict_software_raster",
    "notes",
    "last_opened_at",
)

ALLOWED_COLOR_SCHEMES: tuple[str, ...] = ("auto", "light", "dark")
_SCREEN_RES_RE = re.compile(r"^(\d{3,4})\s*[xX×*,]\s*(\d{3,4})$")


def _normalize_screen_resolution(value: Any) -> str:
    """Normalize ``screen_resolution`` to ``'auto'`` or ``'WxH'`` (800..7680 x 600..4320)."""
    if value is None:
        return "auto"
    cleaned = str(value).strip()
    if not cleaned or cleaned.lower() == "auto":
        return "auto"
    match = _SCREEN_RES_RE.match(cleaned)
    if not match:
        raise ValueError(
            f"屏幕分辨率格式无效 (screen_resolution): {value!r}，应为 'auto' 或 '宽x高'（如 1920x1080）"
        )
    width = int(match.group(1))
    height = int(match.group(2))
    if not (800 <= width <= 7680 and 600 <= height <= 4320):
        raise ValueError(
            f"屏幕分辨率超出有效范围 (screen_resolution, 800..7680 x 600..4320): {value!r}"
        )
    return f"{width}x{height}"


def _normalize_device_scale_factor(value: Any) -> str:
    """Normalize ``device_scale_factor`` to ``'auto'`` or a float string in ``0.5..4.0``."""
    if value is None:
        return "auto"
    if isinstance(value, bool):
        raise ValueError(f"无效的屏幕缩放倍率 (device_scale_factor): {value!r}")
    cleaned = str(value).strip()
    if not cleaned or cleaned.lower() == "auto":
        return "auto"
    try:
        parsed = float(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"屏幕缩放倍率 (device_scale_factor) 必须为 'auto' 或 0.5–4.0 的数字: {value!r}"
        ) from exc
    if not (0.5 <= parsed <= 4.0):
        raise ValueError(
            f"屏幕缩放倍率超出有效范围 (device_scale_factor, 0.5–4.0): {value!r}"
        )
    return f"{parsed:g}"


def _normalize_color_scheme(value: Any) -> str:
    """Normalize ``color_scheme`` to one of auto / light / dark."""
    if value is None:
        return "auto"
    cleaned = str(value).strip().lower()
    if not cleaned:
        return "auto"
    if cleaned not in ALLOWED_COLOR_SCHEMES:
        raise ValueError(
            f"不支持的页面主题模式 (color_scheme): {value!r}，"
            f"允许值: {', '.join(ALLOWED_COLOR_SCHEMES)}"
        )
    return cleaned


def _normalize_browser_brand(value: Any) -> str:
    """Normalize ``browser_brand`` to one of chrome / edge / opera / vivaldi."""
    if value is None:
        return "chrome"
    cleaned = str(value).strip().lower()
    if not cleaned:
        return "chrome"
    if cleaned not in ALLOWED_BROWSER_BRANDS:
        raise ValueError(
            f"不支持的浏览器标识 (browser_brand): {value!r}，"
            f"允许值: {', '.join(ALLOWED_BROWSER_BRANDS)}"
        )
    return cleaned


def _normalize_brand_version(value: Any) -> str:
    """Normalize optional ``brand_version`` string (empty string if omitted)."""
    if value is None:
        return ""
    return str(value).strip()


def _row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    return dict(row) if row is not None else None


def _normalize_bool_int(value: Any, *, default: int = 0) -> int:
    """Normalize a boolean-like value to SQLite integer ``0`` or ``1``."""
    if value is None:
        return default
    if isinstance(value, bool):
        return 1 if value else 0
    if isinstance(value, int):
        return 1 if value != 0 else 0
    if isinstance(value, str):
        stripped = value.strip().lower()
        if not stripped:
            return default
        if stripped in ("0", "false", "no", "off"):
            return 0
        if stripped in ("1", "true", "yes", "on"):
            return 1
        try:
            return 1 if int(stripped) != 0 else 0
        except ValueError:
            return 1 if stripped else default
    return 1 if bool(value) else 0


def _normalize_chain_socks(value: Any) -> str | None:
    """Normalize ``chain_socks_json`` to a JSON string or None."""
    if value is None:
        return None
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str):
        stripped = value.strip()
        return stripped if stripped else None
    raise ValueError("chain_socks_json 必须为 JSON 字符串、字典或 None")


def _normalize_extra_json(value: Any) -> str:
    """Normalize ``extra_json`` to a valid JSON object string (default ``'{}'``)."""
    if value is None:
        return "{}"
    if isinstance(value, dict):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return "{}"
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, dict):
                return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))
        except json.JSONDecodeError:
            pass
        return stripped
    raise ValueError("extra_json 必须为 JSON 字符串、字典或 None")


def _normalize_optional_positive_int(value: Any, field_name: str) -> int | None:
    """Normalize an optional foreign-key or port field to a positive int or None."""
    if value is None:
        return None
    if isinstance(value, bool):
        raise ValueError(f"无效的 {field_name}: {value!r}")
    if isinstance(value, str):
        stripped = value.strip()
        if not stripped:
            return None
        try:
            parsed = int(stripped)
        except ValueError as exc:
            raise ValueError(f"无效的 {field_name}: {value!r}") from exc
    elif isinstance(value, int):
        parsed = value
    else:
        raise ValueError(f"无效的 {field_name}: {value!r}")
    if parsed <= 0:
        raise ValueError(f"无效的 {field_name}: {value!r}")
    return parsed


def _normalize_relay_node_id(value: Any) -> int | None:
    """Normalize ``relay_node_id`` to a positive integer or None."""
    return _normalize_optional_positive_int(value, "relay_node_id")


class VaultDB:
    """SQLite repository for groups, proxy nodes, and browser profiles."""

    def __init__(self, db_path: str | Path) -> None:
        self._is_memory = str(db_path) == ":memory:"
        self.db_path = Path(db_path) if not self._is_memory else Path(":memory:")
        self._lock = threading.RLock()

        if not self._is_memory:
            vault_root = self.db_path.parent
            vault_root.mkdir(parents=True, exist_ok=True)
            for subdir in ("profiles", "logs", "backups"):
                (vault_root / subdir).mkdir(parents=True, exist_ok=True)

        self._conn = sqlite3.connect(
            str(db_path),
            check_same_thread=False,
            timeout=30.0,
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA foreign_keys = ON;")
            if not self._is_memory:
                self._conn.execute("PRAGMA journal_mode = WAL;")
                self._conn.execute("PRAGMA synchronous = NORMAL;")
            self._conn.execute("PRAGMA busy_timeout = 5000;")

        self.init_schema()

    def __enter__(self) -> VaultDB:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def init_schema(self) -> None:
        """Create required tables, indexes, and run idempotent column migrations."""
        with self._lock:
            with self._conn:
                self._conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS groups (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL UNIQUE,
                        color TEXT DEFAULT '#3b82f6',
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE TABLE IF NOT EXISTS node_groups (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL UNIQUE,
                        color TEXT DEFAULT '#C96442',
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE TABLE IF NOT EXISTS subscriptions (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        url TEXT NOT NULL UNIQUE,
                        proxy_port INTEGER DEFAULT NULL,
                        auto_create_profiles INTEGER NOT NULL DEFAULT 0,
                        default_group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
                        node_count INTEGER NOT NULL DEFAULT 0,
                        upload_bytes INTEGER DEFAULT NULL,
                        download_bytes INTEGER DEFAULT NULL,
                        total_bytes INTEGER DEFAULT NULL,
                        expire_timestamp INTEGER DEFAULT NULL,
                        last_updated_at DATETIME DEFAULT NULL,
                        last_error TEXT DEFAULT NULL,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE TABLE IF NOT EXISTS nodes (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT NOT NULL,
                        raw_uri TEXT NOT NULL,
                        protocol TEXT DEFAULT 'vless',
                        host TEXT NOT NULL,
                        port INTEGER NOT NULL,
                        uuid TEXT DEFAULT '',
                        flow TEXT DEFAULT 'xtls-rprx-vision',
                        sni TEXT,
                        public_key TEXT,
                        short_id TEXT,
                        spider_x TEXT DEFAULT '/',
                        fingerprint TEXT DEFAULT 'chrome',
                        network TEXT DEFAULT 'tcp',
                        security TEXT DEFAULT 'reality',
                        extra_json TEXT DEFAULT '{}',
                        group_id INTEGER REFERENCES node_groups(id) ON DELETE SET NULL,
                        subscription_id INTEGER REFERENCES subscriptions(id) ON DELETE SET NULL,
                        relay_node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
                        chain_socks_json TEXT,
                        last_ip TEXT,
                        last_country TEXT,
                        last_city TEXT,
                        last_timezone TEXT,
                        last_latency_ms INTEGER,
                        last_asn TEXT DEFAULT NULL,
                        last_isp TEXT DEFAULT NULL,
                        last_usage_type TEXT DEFAULT NULL,
                        last_is_proxy INTEGER DEFAULT NULL,
                        last_is_hosting INTEGER DEFAULT NULL,
                        last_cf_colo TEXT DEFAULT NULL,
                        last_ip_risk TEXT DEFAULT NULL,
                        last_probe_json TEXT DEFAULT NULL,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE TABLE IF NOT EXISTS profiles (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        code TEXT NOT NULL UNIQUE,
                        name TEXT NOT NULL,
                        group_id INTEGER REFERENCES groups(id) ON DELETE SET NULL,
                        node_id INTEGER REFERENCES nodes(id) ON DELETE SET NULL,
                        local_port INTEGER UNIQUE,
                        fingerprint_seed INTEGER NOT NULL UNIQUE,
                        browser_brand TEXT DEFAULT 'chrome',
                        brand_version TEXT DEFAULT '',
                        platform TEXT DEFAULT 'windows',
                        cpu_cores INTEGER DEFAULT 8,
                        memory_gb INTEGER DEFAULT 8,
                        timezone TEXT DEFAULT 'America/Los_Angeles',
                        lang TEXT DEFAULT 'en-US',
                        window_size TEXT DEFAULT '1366,768',
                        screen_resolution TEXT DEFAULT 'auto',
                        device_scale_factor TEXT DEFAULT 'auto',
                        color_scheme TEXT DEFAULT 'auto',
                        refresh_rate INTEGER DEFAULT NULL,
                        disable_canvas_audio_noise INTEGER NOT NULL DEFAULT 0,
                        strict_software_raster INTEGER NOT NULL DEFAULT 0,
                        notes TEXT DEFAULT '',
                        last_opened_at DATETIME,
                        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );

                    CREATE INDEX IF NOT EXISTS idx_profiles_group_id ON profiles(group_id);

                    CREATE TABLE IF NOT EXISTS app_settings (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL,
                        updated_at DATETIME DEFAULT CURRENT_TIMESTAMP
                    );
                    CREATE INDEX IF NOT EXISTS idx_profiles_node_id ON profiles(node_id);
                    CREATE INDEX IF NOT EXISTS idx_profiles_code ON profiles(code);
                    CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name);
                    CREATE INDEX IF NOT EXISTS idx_subscriptions_default_group_id ON subscriptions(default_group_id);
                    """
                )

                self._ensure_column("profiles", "browser_brand", "TEXT DEFAULT 'chrome'")
                self._ensure_column("profiles", "brand_version", "TEXT DEFAULT ''")
                self._ensure_column("profiles", "screen_resolution", "TEXT DEFAULT 'auto'")
                self._ensure_column("profiles", "device_scale_factor", "TEXT DEFAULT 'auto'")
                self._ensure_column("profiles", "color_scheme", "TEXT DEFAULT 'auto'")
                self._ensure_column("profiles", "refresh_rate", "INTEGER DEFAULT NULL")
                self._ensure_column(
                    "profiles",
                    "disable_canvas_audio_noise",
                    "INTEGER NOT NULL DEFAULT 0",
                )
                self._ensure_column(
                    "profiles",
                    "strict_software_raster",
                    "INTEGER NOT NULL DEFAULT 0",
                )
                self._ensure_column("nodes", "network", "TEXT DEFAULT 'tcp'")
                self._ensure_column("nodes", "security", "TEXT DEFAULT 'reality'")
                self._ensure_column("nodes", "extra_json", "TEXT DEFAULT '{}'")
                self._ensure_column(
                    "nodes",
                    "group_id",
                    "INTEGER REFERENCES node_groups(id) ON DELETE SET NULL",
                )
                self._ensure_column(
                    "nodes",
                    "subscription_id",
                    "INTEGER REFERENCES subscriptions(id) ON DELETE SET NULL",
                )
                self._ensure_column(
                    "nodes",
                    "relay_node_id",
                    "INTEGER REFERENCES nodes(id) ON DELETE SET NULL",
                )
                self._ensure_column("nodes", "last_asn", "TEXT DEFAULT NULL")
                self._ensure_column("nodes", "last_isp", "TEXT DEFAULT NULL")
                self._ensure_column("nodes", "last_usage_type", "TEXT DEFAULT NULL")
                self._ensure_column("nodes", "last_is_proxy", "INTEGER DEFAULT NULL")
                self._ensure_column("nodes", "last_is_hosting", "INTEGER DEFAULT NULL")
                self._ensure_column("nodes", "last_cf_colo", "TEXT DEFAULT NULL")
                self._ensure_column("nodes", "last_ip_risk", "TEXT DEFAULT NULL")
                self._ensure_column("nodes", "last_probe_json", "TEXT DEFAULT NULL")
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_profiles_node_id ON profiles(node_id)"
                )
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_nodes_group_id ON nodes(group_id)"
                )
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_nodes_relay_node_id ON nodes(relay_node_id)"
                )
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_nodes_subscription_id ON nodes(subscription_id)"
                )
                self._conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_nodes_protocol ON nodes(protocol)"
                )

    def _ensure_column(self, table: str, column: str, definition: str) -> None:
        """Add ``column`` to ``table`` if absent (safe additive migration)."""
        rows = self._conn.execute(f"PRAGMA table_info({table})").fetchall()
        existing = {row["name"] for row in rows}
        if column not in existing:
            self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")

    def close(self) -> None:
        """Close the underlying SQLite connection safely."""
        with self._lock:
            self._conn.close()

    # ------------------------------------------------------------------
    # Groups
    # ------------------------------------------------------------------

    def list_groups(self) -> list[dict[str, Any]]:
        """Return all groups ordered by id, annotated with ``profile_count``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT g.id, g.name, g.color, g.created_at,
                       COUNT(p.id) AS profile_count
                FROM groups g
                LEFT JOIN profiles p ON p.group_id = g.id
                GROUP BY g.id
                ORDER BY g.id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def create_group(self, name: str, color: str = "#3b82f6") -> dict[str, Any]:
        """Create a new group and return its record."""
        cleaned_name = (name or "").strip()
        if not cleaned_name:
            raise ValueError("分组名称不能为空")
        cleaned_color = (color or "#3b82f6").strip() or "#3b82f6"
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "INSERT INTO groups (name, color) VALUES (?, ?)",
                    (cleaned_name, cleaned_color),
                )
                group_id = cur.lastrowid
            row = self._conn.execute(
                "SELECT id, name, color, created_at FROM groups WHERE id = ?",
                (group_id,),
            ).fetchone()
            assert row is not None
            return dict(row)

    def update_group(self, group_id: int, name: str, color: str) -> dict[str, Any]:
        """Update an existing group's name and color."""
        cleaned_name = (name or "").strip()
        if not cleaned_name:
            raise ValueError("分组名称不能为空")
        cleaned_color = (color or "#3b82f6").strip() or "#3b82f6"
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "UPDATE groups SET name = ?, color = ? WHERE id = ?",
                    (cleaned_name, cleaned_color, group_id),
                )
                if cur.rowcount == 0:
                    raise ValueError(f"分组不存在: id={group_id}")
            row = self._conn.execute(
                "SELECT id, name, color, created_at FROM groups WHERE id = ?",
                (group_id,),
            ).fetchone()
            assert row is not None
            return dict(row)

    def delete_group(self, group_id: int) -> bool:
        """Delete a group and detach any profiles referencing it."""
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE profiles SET group_id = NULL WHERE group_id = ?",
                    (group_id,),
                )
                cur = self._conn.execute(
                    "DELETE FROM groups WHERE id = ?",
                    (group_id,),
                )
                return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Node Groups
    # ------------------------------------------------------------------

    def list_node_groups(self) -> list[dict[str, Any]]:
        """Return all proxy node groups ordered by id, annotated with ``node_count``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ng.id, ng.name, ng.color, ng.created_at,
                       COUNT(n.id) AS node_count
                FROM node_groups ng
                LEFT JOIN nodes n ON n.group_id = ng.id
                GROUP BY ng.id
                ORDER BY ng.id ASC
                """
            ).fetchall()
            return [dict(r) for r in rows]

    def get_node_group(self, group_id: int) -> dict[str, Any] | None:
        """Fetch a single node group by id with ``node_count``."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT ng.id, ng.name, ng.color, ng.created_at,
                       COUNT(n.id) AS node_count
                FROM node_groups ng
                LEFT JOIN nodes n ON n.group_id = ng.id
                WHERE ng.id = ?
                GROUP BY ng.id
                """,
                (int(group_id),),
            ).fetchone()
            return _row_to_dict(row)

    def get_node_group_by_name(self, name: str) -> dict[str, Any] | None:
        """Fetch a node group by exact (case-insensitive) name."""
        cleaned = (name or "").strip()
        if not cleaned:
            return None
        with self._lock:
            row = self._conn.execute(
                """
                SELECT ng.id, ng.name, ng.color, ng.created_at,
                       COUNT(n.id) AS node_count
                FROM node_groups ng
                LEFT JOIN nodes n ON n.group_id = ng.id
                WHERE LOWER(ng.name) = LOWER(?)
                GROUP BY ng.id
                """,
                (cleaned,),
            ).fetchone()
            return _row_to_dict(row)

    def create_node_group(self, name: str, color: str = "#C96442") -> dict[str, Any]:
        """Create a new proxy node group and return its record."""
        cleaned_name = (name or "").strip()
        if not cleaned_name:
            raise ValueError("节点分组名称不能为空")
        cleaned_color = (color or "#C96442").strip() or "#C96442"
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "INSERT INTO node_groups (name, color) VALUES (?, ?)",
                    (cleaned_name, cleaned_color),
                )
                group_id = int(cur.lastrowid)  # type: ignore[arg-type]
            created = self.get_node_group(group_id)
            assert created is not None
            return created

    def update_node_group(
        self,
        group_id: int,
        name: str,
        color: str = "#C96442",
    ) -> dict[str, Any]:
        """Update an existing node group's name and color."""
        cleaned_name = (name or "").strip()
        if not cleaned_name:
            raise ValueError("节点分组名称不能为空")
        cleaned_color = (color or "#C96442").strip() or "#C96442"
        gid = int(group_id)
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "UPDATE node_groups SET name = ?, color = ? WHERE id = ?",
                    (cleaned_name, cleaned_color, gid),
                )
                if cur.rowcount == 0:
                    raise ValueError(f"节点分组不存在: id={gid}")
            updated = self.get_node_group(gid)
            assert updated is not None
            return updated

    def delete_node_group(self, group_id: int) -> bool:
        """Delete a node group and detach any nodes referencing it (never deletes nodes)."""
        gid = int(group_id)
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE nodes SET group_id = NULL WHERE group_id = ?",
                    (gid,),
                )
                cur = self._conn.execute(
                    "DELETE FROM node_groups WHERE id = ?",
                    (gid,),
                )
                return cur.rowcount > 0

    def _validate_node_group(self, group_id: int | None) -> None:
        if group_id is None:
            return
        row = self._conn.execute(
            "SELECT id FROM node_groups WHERE id = ?",
            (int(group_id),),
        ).fetchone()
        if row is None:
            raise ValueError(f"节点分组不存在: id={group_id}")

    def batch_update_nodes_group(
        self,
        node_ids: list[int],
        group_id: int | None,
    ) -> int:
        """Assign (or clear when ``group_id=None``) the node group for multiple nodes."""
        clean_ids = sorted({int(nid) for nid in (node_ids or [])})
        if not clean_ids:
            return 0
        norm_gid = _normalize_optional_positive_int(group_id, "group_id")
        with self._lock:
            self._validate_node_group(norm_gid)
            placeholders = ", ".join("?" for _ in clean_ids)
            with self._conn:
                cur = self._conn.execute(
                    f"""
                    UPDATE nodes
                    SET group_id = ?, updated_at = CURRENT_TIMESTAMP
                    WHERE id IN ({placeholders})
                    """,
                    [norm_gid, *clean_ids],
                )
                return int(cur.rowcount)

    # ------------------------------------------------------------------
    # Nodes
    # ------------------------------------------------------------------

    def _attach_node_occupancy(
        self,
        nodes: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Attach ``bound_profile_count`` and ``bound_profiles`` via one batched query (zero N+1)."""
        if not nodes:
            return nodes
        node_ids = [int(n["id"]) for n in nodes if n.get("id") is not None]
        grouped: dict[int, list[dict[str, Any]]] = {}
        if node_ids:
            # Chunk at 900 to stay safely below SQLite's bind-parameter limit (999)
            for start in range(0, len(node_ids), 900):
                chunk = node_ids[start : start + 900]
                placeholders = ", ".join("?" for _ in chunk)
                rows = self._conn.execute(
                    f"""
                    SELECT p.id, p.code, p.name, p.node_id,
                           COALESCE(g.name, '') AS group_name
                    FROM profiles p
                    LEFT JOIN groups g ON p.group_id = g.id
                    WHERE p.node_id IN ({placeholders})
                    ORDER BY p.id ASC
                    """,
                    chunk,
                ).fetchall()
                for r in rows:
                    nid = int(r["node_id"])
                    grouped.setdefault(nid, []).append(
                        {
                            "id": int(r["id"]),
                            "code": str(r["code"]),
                            "name": str(r["name"]),
                            "group_name": str(r["group_name"] or ""),
                        }
                    )
        for node in nodes:
            nid = int(node["id"]) if node.get("id") is not None else -1
            bound = grouped.get(nid, [])
            node["bound_profile_count"] = len(bound)
            node["bound_profiles"] = list(bound)
        return nodes

    def list_nodes(
        self,
        search: str = "",
        protocol: str = "",
        subscription_id: int | None = None,
        group_id: int | None = None,
        occupancy: str = "all",
    ) -> list[dict[str, Any]]:
        """List proxy nodes joined with optional node group, relay node, subscription, and occupancy."""
        occ_filter = str(occupancy or "all").strip().lower() or "all"
        if occ_filter not in ("all", "unused", "used"):
            raise ValueError(
                f"不支持的节点占用筛选模式 (occupancy): {occupancy!r}，允许值: all, unused, used"
            )

        where_parts: list[str] = []
        params: list[Any] = []

        proto_filter = (protocol or "").strip().lower()
        if proto_filter:
            where_parts.append("LOWER(COALESCE(n.protocol, 'vless')) = ?")
            params.append(proto_filter)

        if subscription_id is not None:
            where_parts.append("n.subscription_id = ?")
            params.append(int(subscription_id))

        if group_id is not None:
            gid = int(group_id)
            if gid <= 0:
                where_parts.append("n.group_id IS NULL")
            else:
                where_parts.append("n.group_id = ?")
                params.append(gid)

        keyword = (search or "").strip()
        if keyword:
            pattern = f"%{keyword}%"
            where_parts.append(
                "("
                "n.name LIKE ? "
                "OR n.host LIKE ? "
                "OR COALESCE(n.protocol, '') LIKE ? "
                "OR COALESCE(n.sni, '') LIKE ? "
                "OR COALESCE(n.last_country, '') LIKE ? "
                "OR COALESCE(n.last_city, '') LIKE ? "
                "OR COALESCE(n.last_ip, '') LIKE ? "
                "OR COALESCE(s.name, '') LIKE ? "
                "OR COALESCE(ng.name, '') LIKE ?"
                ")"
            )
            params.extend([pattern] * 9)

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT n.*,
                       ng.name AS group_name,
                       ng.color AS group_color,
                       rn.name AS relay_node_name,
                       s.name AS subscription_name
                FROM nodes n
                LEFT JOIN node_groups ng ON n.group_id = ng.id
                LEFT JOIN nodes rn ON n.relay_node_id = rn.id
                LEFT JOIN subscriptions s ON n.subscription_id = s.id
                {where_sql}
                ORDER BY n.id ASC
                """,
                params,
            ).fetchall()
            nodes = self._attach_node_occupancy([dict(r) for r in rows])
            if occ_filter == "unused":
                return [n for n in nodes if int(n.get("bound_profile_count") or 0) == 0]
            if occ_filter == "used":
                return [n for n in nodes if int(n.get("bound_profile_count") or 0) > 0]
            return nodes

    def get_node(self, node_id: int) -> dict[str, Any] | None:
        """Fetch a single node by id, including group, relay, subscription, and occupancy metadata."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT n.*,
                       ng.name AS group_name,
                       ng.color AS group_color,
                       rn.name AS relay_node_name,
                       s.name AS subscription_name
                FROM nodes n
                LEFT JOIN node_groups ng ON n.group_id = ng.id
                LEFT JOIN nodes rn ON n.relay_node_id = rn.id
                LEFT JOIN subscriptions s ON n.subscription_id = s.id
                WHERE n.id = ?
                """,
                (node_id,),
            ).fetchone()
            node = _row_to_dict(row)
            if node is not None:
                self._attach_node_occupancy([node])
            return node

    def _validate_relay_node(self, node_id: int | None, relay_node_id: int | None) -> None:
        """Ensure ``relay_node_id`` refers to an existing node without cycles."""
        if relay_node_id is None:
            return
        if node_id is not None and relay_node_id == node_id:
            raise ValueError("不能将节点自身设为前置跳板")

        target = self._conn.execute(
            "SELECT id, relay_node_id FROM nodes WHERE id = ?",
            (relay_node_id,),
        ).fetchone()
        if target is None:
            raise ValueError(f"前置跳板节点不存在: id={relay_node_id}")

        visited: set[int] = set()
        if node_id is not None:
            visited.add(node_id)

        curr_id: int | None = relay_node_id
        while curr_id is not None:
            if curr_id in visited:
                raise ValueError("前置跳板配置存在循环引用")
            visited.add(curr_id)
            row = self._conn.execute(
                "SELECT relay_node_id FROM nodes WHERE id = ?",
                (curr_id,),
            ).fetchone()
            if row is None:
                break
            curr_id = int(row["relay_node_id"]) if row["relay_node_id"] is not None else None

    def _prepare_node_payload(self, node_data: dict[str, Any] | Any) -> dict[str, Any]:
        if is_dataclass(node_data) and not isinstance(node_data, type):
            data = asdict(node_data)
        elif isinstance(node_data, dict):
            data = dict(node_data)
        else:
            raise TypeError("node_data 必须为 dict 或 dataclass")

        payload: dict[str, Any] = {
            k: data[k] for k in _NODE_COLUMNS if k in data
        }

        for required in ("name", "raw_uri", "host", "port"):
            if required not in payload or payload[required] in (None, ""):
                raise ValueError(f"节点缺少必填字段: {required}")

        payload["protocol"] = (
            str(payload.get("protocol") or "vless").strip().lower() or "vless"
        )
        payload["port"] = int(payload["port"])
        raw_uuid = payload.get("uuid")
        payload["uuid"] = "" if raw_uuid is None else str(raw_uuid).strip()
        payload["extra_json"] = _normalize_extra_json(payload.get("extra_json"))
        if "group_id" in payload:
            payload["group_id"] = _normalize_optional_positive_int(
                payload["group_id"], "group_id"
            )
        if "subscription_id" in payload:
            payload["subscription_id"] = _normalize_optional_positive_int(
                payload["subscription_id"], "subscription_id"
            )
        if "relay_node_id" in payload:
            payload["relay_node_id"] = _normalize_relay_node_id(
                payload["relay_node_id"]
            )
        if "chain_socks_json" in payload:
            payload["chain_socks_json"] = _normalize_chain_socks(
                payload["chain_socks_json"]
            )
        return payload

    def create_node(self, node_data: dict[str, Any]) -> dict[str, Any]:
        """Insert a single proxy node and return the created row."""
        payload = self._prepare_node_payload(node_data)
        cols = list(payload.keys())
        placeholders = ", ".join("?" for _ in cols)
        col_sql = ", ".join(cols)
        values = [payload[c] for c in cols]

        with self._lock:
            self._validate_node_group(payload.get("group_id"))
            self._validate_relay_node(None, payload.get("relay_node_id"))
            with self._conn:
                cur = self._conn.execute(
                    f"INSERT INTO nodes ({col_sql}) VALUES ({placeholders})",
                    values,
                )
                node_id = int(cur.lastrowid)  # type: ignore[arg-type]
            created = self.get_node(node_id)
            assert created is not None
            return created

    def bulk_create_nodes(self, nodes_data: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Insert multiple proxy nodes atomically inside a single transaction."""
        if not nodes_data:
            return []
        prepared = [self._prepare_node_payload(item) for item in nodes_data]
        created_ids: list[int] = []
        with self._lock:
            for payload in prepared:
                self._validate_node_group(payload.get("group_id"))
                self._validate_relay_node(None, payload.get("relay_node_id"))
            with self._conn:
                for payload in prepared:
                    cols = list(payload.keys())
                    placeholders = ", ".join("?" for _ in cols)
                    col_sql = ", ".join(cols)
                    values = [payload[c] for c in cols]
                    cur = self._conn.execute(
                        f"INSERT INTO nodes ({col_sql}) VALUES ({placeholders})",
                        values,
                    )
                    assert cur.lastrowid is not None
                    created_ids.append(int(cur.lastrowid))
            placeholders = ", ".join("?" for _ in created_ids)
            rows = self._conn.execute(
                f"""
                SELECT n.*,
                       ng.name AS group_name,
                       ng.color AS group_color,
                       rn.name AS relay_node_name,
                       s.name AS subscription_name
                FROM nodes n
                LEFT JOIN node_groups ng ON n.group_id = ng.id
                LEFT JOIN nodes rn ON n.relay_node_id = rn.id
                LEFT JOIN subscriptions s ON n.subscription_id = s.id
                WHERE n.id IN ({placeholders})
                """,
                created_ids,
            ).fetchall()
            by_id = {int(r["id"]): dict(r) for r in rows}
            ordered = [by_id[nid] for nid in created_ids if nid in by_id]
            return self._attach_node_occupancy(ordered)

    def update_node(self, node_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        """Update editable fields on an existing node."""
        updates: dict[str, Any] = {
            k: fields[k] for k in _NODE_COLUMNS if k in fields
        }
        if "protocol" in updates and updates["protocol"] is not None:
            updates["protocol"] = str(updates["protocol"]).strip().lower() or "vless"
        if "port" in updates and updates["port"] is not None:
            updates["port"] = int(updates["port"])
        if "uuid" in updates:
            updates["uuid"] = "" if updates["uuid"] is None else str(updates["uuid"]).strip()
        if "extra_json" in updates:
            updates["extra_json"] = _normalize_extra_json(updates["extra_json"])
        if "group_id" in updates:
            updates["group_id"] = _normalize_optional_positive_int(
                updates["group_id"], "group_id"
            )
        if "subscription_id" in updates:
            updates["subscription_id"] = _normalize_optional_positive_int(
                updates["subscription_id"], "subscription_id"
            )
        if "relay_node_id" in updates:
            updates["relay_node_id"] = _normalize_relay_node_id(
                updates["relay_node_id"]
            )
        if "chain_socks_json" in updates:
            updates["chain_socks_json"] = _normalize_chain_socks(
                updates["chain_socks_json"]
            )

        with self._lock:
            existing = self.get_node(node_id)
            if existing is None:
                raise ValueError(f"节点不存在: id={node_id}")
            if not updates:
                return existing

            if "group_id" in updates:
                self._validate_node_group(updates["group_id"])
            if "relay_node_id" in updates:
                self._validate_relay_node(node_id, updates["relay_node_id"])

            set_clauses = [f"{col} = ?" for col in updates]
            set_clauses.append("updated_at = CURRENT_TIMESTAMP")
            values = list(updates.values()) + [node_id]

            with self._conn:
                self._conn.execute(
                    f"UPDATE nodes SET {', '.join(set_clauses)} WHERE id = ?",
                    values,
                )
            updated = self.get_node(node_id)
            assert updated is not None
            return updated

    def update_node_probe(
        self,
        node_id: int,
        *,
        ip: str,
        country: str,
        city: str,
        timezone: str,
        latency_ms: int,
        asn: str | None = None,
        isp: str | None = None,
        usage_type: str | None = None,
        is_proxy: bool | int | None = None,
        is_hosting: bool | int | None = None,
        cf_colo: str | None = None,
        ip_risk: str | None = None,
        probe_json: str | dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record latest exit-IP probe result, latency, and optional IP quality metadata."""
        norm_asn = str(asn).strip() if asn is not None and str(asn).strip() else None
        norm_isp = str(isp).strip() if isp is not None and str(isp).strip() else None
        norm_usage = (
            str(usage_type).strip().upper()
            if usage_type is not None and str(usage_type).strip()
            else None
        )
        norm_proxy = None if is_proxy is None else (1 if bool(is_proxy) else 0)
        norm_hosting = None if is_hosting is None else (1 if bool(is_hosting) else 0)
        norm_colo = (
            str(cf_colo).strip().upper()
            if cf_colo is not None and str(cf_colo).strip()
            else None
        )
        norm_risk: str | None = None
        if ip_risk is not None and str(ip_risk).strip():
            cand_risk = str(ip_risk).strip().lower()
            if cand_risk in ("low", "medium", "high"):
                norm_risk = cand_risk
            else:
                raise ValueError(f"无效的 ip_risk 值: {ip_risk!r}，允许值: low, medium, high")

        if isinstance(probe_json, dict):
            norm_probe_json: str | None = json.dumps(
                probe_json, ensure_ascii=False, separators=(",", ":")
            )
        elif isinstance(probe_json, str):
            norm_probe_json = probe_json.strip() or None
        else:
            norm_probe_json = None

        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    """
                    UPDATE nodes
                    SET last_ip = ?,
                        last_country = ?,
                        last_city = ?,
                        last_timezone = ?,
                        last_latency_ms = ?,
                        last_asn = ?,
                        last_isp = ?,
                        last_usage_type = ?,
                        last_is_proxy = ?,
                        last_is_hosting = ?,
                        last_cf_colo = ?,
                        last_ip_risk = ?,
                        last_probe_json = ?,
                        updated_at = CURRENT_TIMESTAMP
                    WHERE id = ?
                    """,
                    (
                        ip,
                        country,
                        city,
                        timezone,
                        int(latency_ms),
                        norm_asn,
                        norm_isp,
                        norm_usage,
                        norm_proxy,
                        norm_hosting,
                        norm_colo,
                        norm_risk,
                        norm_probe_json,
                        node_id,
                    ),
                )
                if cur.rowcount == 0:
                    raise ValueError(f"节点不存在: id={node_id}")
            updated = self.get_node(node_id)
            assert updated is not None
            return updated

    def delete_node(self, node_id: int) -> bool:
        """Delete a node and clear profile and relay references pointing to it."""
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE profiles SET node_id = NULL WHERE node_id = ?",
                    (node_id,),
                )
                self._conn.execute(
                    "UPDATE nodes SET relay_node_id = NULL WHERE relay_node_id = ?",
                    (node_id,),
                )
                cur = self._conn.execute(
                    "DELETE FROM nodes WHERE id = ?",
                    (node_id,),
                )
                return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Subscriptions
    # ------------------------------------------------------------------

    def list_subscriptions(self) -> list[dict[str, Any]]:
        """Return all subscriptions annotated with ``default_group_name`` and live ``node_count``."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT s.*,
                       g.name AS default_group_name,
                       (SELECT COUNT(*) FROM nodes n WHERE n.subscription_id = s.id) AS live_node_count
                FROM subscriptions s
                LEFT JOIN groups g ON g.id = s.default_group_id
                ORDER BY s.id ASC
                """
            ).fetchall()
            results: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["node_count"] = int(item.pop("live_node_count"))
                results.append(item)
            return results

    def get_subscription(self, sub_id: int) -> dict[str, Any] | None:
        """Fetch a single subscription by id with ``default_group_name`` and live ``node_count``."""
        with self._lock:
            row = self._conn.execute(
                """
                SELECT s.*,
                       g.name AS default_group_name,
                       (SELECT COUNT(*) FROM nodes n WHERE n.subscription_id = s.id) AS live_node_count
                FROM subscriptions s
                LEFT JOIN groups g ON g.id = s.default_group_id
                WHERE s.id = ?
                """,
                (int(sub_id),),
            ).fetchone()
            if row is None:
                return None
            item = dict(row)
            item["node_count"] = int(item.pop("live_node_count"))
            return item

    def create_subscription(self, data: dict[str, Any]) -> dict[str, Any]:
        """Create a new subscription record."""
        if not isinstance(data, dict):
            raise TypeError("subscription data 必须为 dict")

        name = str(data.get("name") or "").strip()
        url = str(data.get("url") or "").strip()
        if not name:
            raise ValueError("订阅名称不能为空")
        if not url:
            raise ValueError("订阅链接不能为空")

        proxy_port = _normalize_optional_positive_int(data.get("proxy_port"), "proxy_port")
        auto_create_profiles = _normalize_bool_int(data.get("auto_create_profiles"), default=0)
        default_group_id = _normalize_optional_positive_int(
            data.get("default_group_id"), "default_group_id"
        )

        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    """
                    INSERT INTO subscriptions (
                        name, url, proxy_port, auto_create_profiles, default_group_id
                    ) VALUES (?, ?, ?, ?, ?)
                    """,
                    (name, url, proxy_port, auto_create_profiles, default_group_id),
                )
                sub_id = int(cur.lastrowid)  # type: ignore[arg-type]
            created = self.get_subscription(sub_id)
            assert created is not None
            return created

    def update_subscription(self, sub_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        """Update editable fields on an existing subscription."""
        if not isinstance(fields, dict):
            raise TypeError("fields 必须为 dict")

        updates: dict[str, Any] = {
            k: fields[k] for k in _SUBSCRIPTION_COLUMNS if k in fields
        }
        if "name" in updates:
            cleaned_name = str(updates["name"] or "").strip()
            if not cleaned_name:
                raise ValueError("订阅名称不能为空")
            updates["name"] = cleaned_name
        if "url" in updates:
            cleaned_url = str(updates["url"] or "").strip()
            if not cleaned_url:
                raise ValueError("订阅链接不能为空")
            updates["url"] = cleaned_url
        if "proxy_port" in updates:
            updates["proxy_port"] = _normalize_optional_positive_int(
                updates["proxy_port"], "proxy_port"
            )
        if "auto_create_profiles" in updates:
            updates["auto_create_profiles"] = _normalize_bool_int(
                updates["auto_create_profiles"], default=0
            )
        if "default_group_id" in updates:
            updates["default_group_id"] = _normalize_optional_positive_int(
                updates["default_group_id"], "default_group_id"
            )

        with self._lock:
            existing = self.get_subscription(sub_id)
            if existing is None:
                raise ValueError(f"订阅不存在: id={sub_id}")
            if not updates:
                return existing

            set_sql = ", ".join(f"{col} = ?" for col in updates)
            values = list(updates.values()) + [int(sub_id)]
            with self._conn:
                self._conn.execute(
                    f"UPDATE subscriptions SET {set_sql} WHERE id = ?",
                    values,
                )
            updated = self.get_subscription(sub_id)
            assert updated is not None
            return updated

    def delete_subscription(self, sub_id: int, delete_nodes: bool = False) -> bool:
        """Delete a subscription, optionally deleting all nodes belonging to it."""
        sid = int(sub_id)
        with self._lock:
            with self._conn:
                if delete_nodes:
                    node_rows = self._conn.execute(
                        "SELECT id FROM nodes WHERE subscription_id = ?",
                        (sid,),
                    ).fetchall()
                    node_ids = [int(r["id"]) for r in node_rows]
                    if node_ids:
                        placeholders = ", ".join("?" for _ in node_ids)
                        self._conn.execute(
                            f"UPDATE profiles SET node_id = NULL WHERE node_id IN ({placeholders})",
                            node_ids,
                        )
                        self._conn.execute(
                            f"UPDATE nodes SET relay_node_id = NULL WHERE relay_node_id IN ({placeholders})",
                            node_ids,
                        )
                        self._conn.execute(
                            f"DELETE FROM nodes WHERE id IN ({placeholders})",
                            node_ids,
                        )
                else:
                    self._conn.execute(
                        "UPDATE nodes SET subscription_id = NULL WHERE subscription_id = ?",
                        (sid,),
                    )
                cur = self._conn.execute(
                    "DELETE FROM subscriptions WHERE id = ?",
                    (sid,),
                )
                return cur.rowcount > 0

    def sync_subscription_nodes(
        self,
        sub_id: int,
        parsed_nodes: list[dict[str, Any] | Any],
        userinfo: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Incrementally sync nodes for a subscription while preserving bound node IDs.

        - Matches existing nodes by ``(protocol, host, port, name)`` first, then
          ``(protocol, host, port)`` and updates them IN PLACE (preserving ``id``,
          ``relay_node_id``, ``chain_socks_json``, and ``profiles.node_id`` bindings).
        - Inserts brand-new nodes with ``subscription_id = sub_id``.
        - Removes stale nodes ONLY IF they are NOT bound to any profile and NOT
          referenced as a ``relay_node_id``.
        """
        sid = int(sub_id)
        with self._lock:
            existing_sub = self.get_subscription(sid)
            if existing_sub is None:
                raise ValueError(f"订阅不存在: id={sid}")

            if error is not None:
                with self._conn:
                    self._conn.execute(
                        "UPDATE subscriptions SET last_error = ? WHERE id = ?",
                        (str(error), sid),
                    )
                return {
                    "added": 0,
                    "updated": 0,
                    "removed": 0,
                    "added_nodes": [],
                    "subscription": self.get_subscription(sid),
                }

            prepared: list[dict[str, Any]] = []
            for item in parsed_nodes:
                payload = self._prepare_node_payload(item)
                payload["subscription_id"] = sid
                prepared.append(payload)

            existing_rows = [
                dict(r)
                for r in self._conn.execute(
                    "SELECT * FROM nodes WHERE subscription_id = ? ORDER BY id ASC",
                    (sid,),
                ).fetchall()
            ]

            by_exact: dict[tuple[str, str, int, str], list[int]] = {}
            by_endpoint: dict[tuple[str, str, int], list[int]] = {}
            for row in existing_rows:
                nid = int(row["id"])
                proto = str(row.get("protocol") or "vless").lower()
                host = str(row.get("host") or "")
                port = int(row["port"])
                name = str(row.get("name") or "")
                by_exact.setdefault((proto, host, port, name), []).append(nid)
                by_endpoint.setdefault((proto, host, port), []).append(nid)

            matched_existing_ids: set[int] = set()
            assignments: list[int | None] = [None] * len(prepared)

            # Pass 1: exact (protocol, host, port, name)
            for idx, payload in enumerate(prepared):
                key = (
                    str(payload["protocol"]).lower(),
                    str(payload["host"]),
                    int(payload["port"]),
                    str(payload["name"]),
                )
                candidates = by_exact.get(key) or []
                for cid in candidates:
                    if cid not in matched_existing_ids:
                        matched_existing_ids.add(cid)
                        assignments[idx] = cid
                        break

            # Pass 2: fallback (protocol, host, port)
            for idx, payload in enumerate(prepared):
                if assignments[idx] is not None:
                    continue
                key = (
                    str(payload["protocol"]).lower(),
                    str(payload["host"]),
                    int(payload["port"]),
                )
                candidates = by_endpoint.get(key) or []
                for cid in candidates:
                    if cid not in matched_existing_ids:
                        matched_existing_ids.add(cid)
                        assignments[idx] = cid
                        break

            added_ids: list[int] = []
            updated_count = 0
            removed_count = 0

            _SYNC_UPDATE_FIELDS = (
                "name",
                "raw_uri",
                "protocol",
                "host",
                "port",
                "uuid",
                "flow",
                "sni",
                "public_key",
                "short_id",
                "spider_x",
                "fingerprint",
                "network",
                "security",
                "extra_json",
            )

            with self._conn:
                for idx, payload in enumerate(prepared):
                    target_id = assignments[idx]
                    if target_id is not None:
                        update_cols = [c for c in _SYNC_UPDATE_FIELDS if c in payload]
                        set_clauses = [f"{c} = ?" for c in update_cols]
                        set_clauses.append("updated_at = CURRENT_TIMESTAMP")
                        values = [payload[c] for c in update_cols] + [target_id]
                        self._conn.execute(
                            f"UPDATE nodes SET {', '.join(set_clauses)} WHERE id = ?",
                            values,
                        )
                        updated_count += 1
                    else:
                        cols = list(payload.keys())
                        placeholders = ", ".join("?" for _ in cols)
                        col_sql = ", ".join(cols)
                        values = [payload[c] for c in cols]
                        cur = self._conn.execute(
                            f"INSERT INTO nodes ({col_sql}) VALUES ({placeholders})",
                            values,
                        )
                        assert cur.lastrowid is not None
                        added_ids.append(int(cur.lastrowid))

                # Stale nodes: delete ONLY if unbound and not referenced as relay
                stale_ids = [
                    int(row["id"])
                    for row in existing_rows
                    if int(row["id"]) not in matched_existing_ids
                ]
                for stale_id in stale_ids:
                    in_profile = self._conn.execute(
                        "SELECT 1 FROM profiles WHERE node_id = ? LIMIT 1",
                        (stale_id,),
                    ).fetchone()
                    if in_profile is not None:
                        continue
                    in_relay = self._conn.execute(
                        "SELECT 1 FROM nodes WHERE relay_node_id = ? LIMIT 1",
                        (stale_id,),
                    ).fetchone()
                    if in_relay is not None:
                        continue
                    cur = self._conn.execute(
                        "DELETE FROM nodes WHERE id = ?",
                        (stale_id,),
                    )
                    if cur.rowcount > 0:
                        removed_count += 1

                # Refresh subscription stats
                live_count = int(
                    self._conn.execute(
                        "SELECT COUNT(*) FROM nodes WHERE subscription_id = ?",
                        (sid,),
                    ).fetchone()[0]
                )

                sub_updates: dict[str, Any] = {
                    "node_count": live_count,
                    "last_error": None,
                }
                if isinstance(userinfo, dict):
                    for k in ("upload_bytes", "download_bytes", "total_bytes", "expire_timestamp"):
                        if k in userinfo and userinfo[k] is not None:
                            sub_updates[k] = int(userinfo[k])

                set_parts = [f"{col} = ?" for col in sub_updates]
                set_parts.append("last_updated_at = CURRENT_TIMESTAMP")
                self._conn.execute(
                    f"UPDATE subscriptions SET {', '.join(set_parts)} WHERE id = ?",
                    [*sub_updates.values(), sid],
                )

            added_nodes: list[dict[str, Any]] = []
            if added_ids:
                placeholders = ", ".join("?" for _ in added_ids)
                rows = self._conn.execute(
                    f"""
                    SELECT n.*,
                           ng.name AS group_name,
                           ng.color AS group_color,
                           rn.name AS relay_node_name,
                           s.name AS subscription_name
                    FROM nodes n
                    LEFT JOIN node_groups ng ON n.group_id = ng.id
                    LEFT JOIN nodes rn ON n.relay_node_id = rn.id
                    LEFT JOIN subscriptions s ON n.subscription_id = s.id
                    WHERE n.id IN ({placeholders})
                    """,
                    added_ids,
                ).fetchall()
                by_id = {int(r["id"]): dict(r) for r in rows}
                added_nodes = self._attach_node_occupancy(
                    [by_id[nid] for nid in added_ids if nid in by_id]
                )

            return {
                "added": len(added_ids),
                "updated": updated_count,
                "removed": removed_count,
                "added_nodes": added_nodes,
                "subscription": self.get_subscription(sid),
            }

    # ------------------------------------------------------------------
    # Profiles
    # ------------------------------------------------------------------

    _PROFILE_SELECT_SQL = """
        SELECT p.*,
               g.name AS group_name,
               g.color AS group_color,
               n.name AS node_name,
               n.protocol AS node_protocol,
               n.extra_json AS node_extra_json,
               n.group_id AS node_group_id,
               ng.name AS node_group_name,
               ng.color AS node_group_color,
               n.last_country AS node_country,
               n.last_city AS node_city,
               n.last_ip AS node_last_ip,
               n.last_latency_ms AS node_latency_ms,
               n.last_asn AS node_asn,
               n.last_isp AS node_isp,
               n.last_usage_type AS node_usage_type,
               n.last_is_proxy AS node_is_proxy,
               n.last_is_hosting AS node_is_hosting,
               n.last_cf_colo AS node_cf_colo,
               n.last_ip_risk AS node_ip_risk,
               n.last_probe_json AS node_probe_json
        FROM profiles p
        LEFT JOIN groups g ON g.id = p.group_id
        LEFT JOIN nodes n ON n.id = p.node_id
        LEFT JOIN node_groups ng ON ng.id = n.group_id
    """

    def list_profiles(
        self,
        *,
        group_id: int | None = None,
        search: str = "",
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        """Return paginated profiles joined with group and node summary fields."""
        safe_page = max(1, int(page))
        safe_size = max(1, min(1000, int(page_size)))
        offset = (safe_page - 1) * safe_size

        where_parts: list[str] = []
        params: list[Any] = []

        if group_id is not None:
            where_parts.append("p.group_id = ?")
            params.append(int(group_id))

        keyword = (search or "").strip()
        if keyword:
            pattern = f"%{keyword}%"
            where_parts.append(
                "("
                "p.code LIKE ? OR p.name LIKE ? OR COALESCE(p.notes, '') LIKE ? "
                "OR COALESCE(n.name, '') LIKE ? OR COALESCE(n.last_country, '') LIKE ? "
                "OR COALESCE(n.last_city, '') LIKE ? OR COALESCE(n.last_ip, '') LIKE ?"
                ")"
            )
            params.extend([pattern] * 7)

        where_sql = f"WHERE {' AND '.join(where_parts)}" if where_parts else ""

        with self._lock:
            total_row = self._conn.execute(
                f"""
                SELECT COUNT(*) AS cnt
                FROM profiles p
                LEFT JOIN nodes n ON n.id = p.node_id
                {where_sql}
                """,
                params,
            ).fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            rows = self._conn.execute(
                f"""
                {self._PROFILE_SELECT_SQL}
                {where_sql}
                ORDER BY p.id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, safe_size, offset],
            ).fetchall()

            return {
                "items": [dict(r) for r in rows],
                "total": total,
                "page": safe_page,
                "page_size": safe_size,
            }

    def list_all_bound_profiles(self) -> list[dict[str, Any]]:
        """Return all profiles with both a bound node and an assigned local port."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT p.id AS id,
                       p.id AS profile_id,
                       p.code AS code,
                       p.name AS name,
                       p.group_id AS group_id,
                       p.node_id AS node_id,
                       p.local_port AS local_port,
                       n.name AS node_name,
                       n.raw_uri AS raw_uri,
                       n.protocol AS protocol,
                       n.host AS host,
                       n.port AS port,
                       n.uuid AS uuid,
                       n.flow AS flow,
                       n.sni AS sni,
                       n.public_key AS public_key,
                       n.short_id AS short_id,
                       n.spider_x AS spider_x,
                       n.fingerprint AS fingerprint,
                       n.network AS network,
                       n.security AS security,
                       n.extra_json AS extra_json,
                       n.relay_node_id AS relay_node_id,
                       n.chain_socks_json AS chain_socks_json,
                       rn.id AS _relay_id,
                       rn.name AS _relay_name,
                       rn.protocol AS _relay_protocol,
                       rn.host AS _relay_host,
                       rn.port AS _relay_port,
                       rn.uuid AS _relay_uuid,
                       rn.flow AS _relay_flow,
                       rn.sni AS _relay_sni,
                       rn.public_key AS _relay_public_key,
                       rn.short_id AS _relay_short_id,
                       rn.spider_x AS _relay_spider_x,
                       rn.fingerprint AS _relay_fingerprint,
                       rn.network AS _relay_network,
                       rn.security AS _relay_security,
                       rn.extra_json AS _relay_extra_json
                FROM profiles p
                INNER JOIN nodes n ON n.id = p.node_id
                LEFT JOIN nodes rn ON n.relay_node_id = rn.id
                WHERE p.node_id IS NOT NULL
                  AND p.local_port IS NOT NULL
                ORDER BY p.local_port ASC, p.id ASC
                """
            ).fetchall()
            results: list[dict[str, Any]] = []
            for r in rows:
                row_dict = dict(r)
                relay_id = row_dict.pop("_relay_id")
                relay_fields = {
                    "name": row_dict.pop("_relay_name"),
                    "protocol": row_dict.pop("_relay_protocol"),
                    "host": row_dict.pop("_relay_host"),
                    "port": row_dict.pop("_relay_port"),
                    "uuid": row_dict.pop("_relay_uuid"),
                    "flow": row_dict.pop("_relay_flow"),
                    "sni": row_dict.pop("_relay_sni"),
                    "public_key": row_dict.pop("_relay_public_key"),
                    "short_id": row_dict.pop("_relay_short_id"),
                    "spider_x": row_dict.pop("_relay_spider_x"),
                    "fingerprint": row_dict.pop("_relay_fingerprint"),
                    "network": row_dict.pop("_relay_network"),
                    "security": row_dict.pop("_relay_security"),
                    "extra_json": row_dict.pop("_relay_extra_json"),
                }
                if relay_id is not None:
                    row_dict["relay_node"] = {"id": relay_id, **relay_fields}
                else:
                    row_dict["relay_node"] = None
                results.append(row_dict)
            return results

    def get_profile(self, profile_id: int) -> dict[str, Any] | None:
        """Fetch a single profile joined with group and node metadata."""
        with self._lock:
            row = self._conn.execute(
                f"{self._PROFILE_SELECT_SQL} WHERE p.id = ?",
                (profile_id,),
            ).fetchone()
            return _row_to_dict(row)

    def get_profile_by_code(self, code: str) -> dict[str, Any] | None:
        """Fetch a single profile by ``code`` (case-insensitive, e.g. ``'ACC-001'``)."""
        cleaned = str(code or "").strip()
        if not cleaned:
            return None
        with self._lock:
            row = self._conn.execute(
                f"{self._PROFILE_SELECT_SQL} WHERE UPPER(p.code) = UPPER(?)",
                (cleaned,),
            ).fetchone()
            return _row_to_dict(row)

    def get_used_ports(self) -> set[int]:
        """Return the set of all currently assigned ``local_port`` values."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT local_port FROM profiles WHERE local_port IS NOT NULL"
            ).fetchall()
            return {int(r["local_port"]) for r in rows}

    def generate_next_code(self, prefix: str = "ACC") -> str:
        """Generate the next monotonic sequential profile code such as ``ACC-001``.

        Never reuses a deleted profile's code or collides with any leftover
        ``{vault_root}/profiles/<code>`` directory on disk, preventing a newly
        created profile from inheriting another profile's cookies or sessions.
        """
        clean_prefix = (prefix or "ACC").strip().upper() or "ACC"
        pattern = re.compile(rf"^{re.escape(clean_prefix)}-(\d+)$", re.IGNORECASE)
        seq_key = f"profile_code_seq:{clean_prefix}"
        with self._lock:
            rows = self._conn.execute(
                "SELECT code FROM profiles WHERE code LIKE ?",
                (f"{clean_prefix}-%",),
            ).fetchall()
            existing_codes = {str(r["code"]).upper() for r in rows}

            # Also include any existing profile directories on disk (e.g. from deleted
            # profiles whose data dir was retained) so a new profile never mounts old cookies.
            profiles_dir = self.db_path.parent / "profiles"
            if profiles_dir.is_dir():
                try:
                    for child in profiles_dir.iterdir():
                        if child.is_dir():
                            existing_codes.add(child.name.upper())
                except OSError:
                    pass

            max_num = 0
            raw_seq = self.get_setting(seq_key)
            if raw_seq is not None:
                try:
                    max_num = max(max_num, int(str(raw_seq).strip()))
                except ValueError:
                    pass

            for code in existing_codes:
                match = pattern.match(code)
                if match:
                    max_num = max(max_num, int(match.group(1)))

            candidate_num = max_num + 1
            while True:
                candidate = f"{clean_prefix}-{candidate_num:03d}"
                if candidate.upper() not in existing_codes:
                    return candidate
                candidate_num += 1

    def generate_unique_seed(self) -> int:
        """Generate a unique positive 32-bit fingerprint seed."""
        with self._lock:
            for _ in range(1000):
                seed = secrets.randbelow(2_147_483_646 - 100_000) + 100_000
                row = self._conn.execute(
                    "SELECT 1 FROM profiles WHERE fingerprint_seed = ?",
                    (seed,),
                ).fetchone()
                if row is None:
                    return seed
        raise RuntimeError("无法生成唯一的 fingerprint_seed")

    def create_profile(self, profile_data: dict[str, Any]) -> dict[str, Any]:
        """Create a new browser profile, auto-generating code and seed if omitted."""
        if not isinstance(profile_data, dict):
            raise TypeError("profile_data 必须为 dict")

        with self._lock:
            payload: dict[str, Any] = {
                k: profile_data[k] for k in _PROFILE_COLUMNS if k in profile_data
            }

            code = str(payload.get("code") or "").strip()
            if not code:
                code = self.generate_next_code()
            payload["code"] = code

            name = str(payload.get("name") or "").strip()
            payload["name"] = name or code

            if payload.get("fingerprint_seed") is None:
                payload["fingerprint_seed"] = self.generate_unique_seed()
            else:
                payload["fingerprint_seed"] = int(payload["fingerprint_seed"])

            for int_field in ("group_id", "node_id", "local_port", "cpu_cores", "memory_gb", "refresh_rate"):
                if int_field in payload and payload[int_field] is not None and str(payload[int_field]).strip() != "":
                    payload[int_field] = int(payload[int_field])
                elif int_field in payload and str(payload[int_field] or "").strip() == "":
                    payload[int_field] = None

            payload["browser_brand"] = _normalize_browser_brand(payload.get("browser_brand"))
            payload["brand_version"] = _normalize_brand_version(payload.get("brand_version"))
            payload["screen_resolution"] = _normalize_screen_resolution(
                payload.get("screen_resolution")
            )
            payload["device_scale_factor"] = _normalize_device_scale_factor(
                payload.get("device_scale_factor")
            )
            payload["color_scheme"] = _normalize_color_scheme(payload.get("color_scheme"))
            payload["disable_canvas_audio_noise"] = _normalize_bool_int(
                payload.get("disable_canvas_audio_noise"),
                default=0,
            )
            payload["strict_software_raster"] = _normalize_bool_int(
                payload.get("strict_software_raster"),
                default=0,
            )

            cols = list(payload.keys())
            placeholders = ", ".join("?" for _ in cols)
            col_sql = ", ".join(cols)
            values = [payload[c] for c in cols]

            with self._conn:
                cur = self._conn.execute(
                    f"INSERT INTO profiles ({col_sql}) VALUES ({placeholders})",
                    values,
                )
                profile_id = int(cur.lastrowid)  # type: ignore[arg-type]
                m_seq = re.match(r"^([A-Za-z0-9_]+)-(\d+)$", code)
                if m_seq:
                    seq_key = f"profile_code_seq:{m_seq.group(1).upper()}"
                    seq_num = int(m_seq.group(2))
                    prev_row = self._conn.execute(
                        "SELECT value FROM app_settings WHERE key = ?",
                        (seq_key,),
                    ).fetchone()
                    prev_num = 0
                    if prev_row is not None:
                        try:
                            prev_num = int(str(prev_row["value"]).strip())
                        except ValueError:
                            prev_num = 0
                    if seq_num > prev_num:
                        self._conn.execute(
                            """
                            INSERT INTO app_settings (key, value, updated_at)
                            VALUES (?, ?, CURRENT_TIMESTAMP)
                            ON CONFLICT(key) DO UPDATE SET
                                value = excluded.value,
                                updated_at = CURRENT_TIMESTAMP
                            """,
                            (seq_key, str(seq_num)),
                        )

            created = self.get_profile(profile_id)
            assert created is not None
            return created

    def update_profile(self, profile_id: int, fields: dict[str, Any]) -> dict[str, Any]:
        """Update editable fields of an existing profile."""
        updates: dict[str, Any] = {
            k: fields[k] for k in _PROFILE_COLUMNS if k in fields
        }

        for int_field in ("group_id", "node_id", "local_port", "fingerprint_seed", "cpu_cores", "memory_gb", "refresh_rate"):
            if int_field in updates:
                val = updates[int_field]
                if val is None or (isinstance(val, str) and not val.strip()):
                    updates[int_field] = None
                else:
                    updates[int_field] = int(val)

        if "browser_brand" in updates:
            updates["browser_brand"] = _normalize_browser_brand(updates["browser_brand"])
        if "brand_version" in updates:
            updates["brand_version"] = _normalize_brand_version(updates["brand_version"])
        if "screen_resolution" in updates:
            updates["screen_resolution"] = _normalize_screen_resolution(
                updates["screen_resolution"]
            )
        if "device_scale_factor" in updates:
            updates["device_scale_factor"] = _normalize_device_scale_factor(
                updates["device_scale_factor"]
            )
        if "color_scheme" in updates:
            updates["color_scheme"] = _normalize_color_scheme(updates["color_scheme"])

        if "disable_canvas_audio_noise" in updates:
            updates["disable_canvas_audio_noise"] = _normalize_bool_int(
                updates["disable_canvas_audio_noise"],
                default=0,
            )
        if "strict_software_raster" in updates:
            updates["strict_software_raster"] = _normalize_bool_int(
                updates["strict_software_raster"],
                default=0,
            )

        with self._lock:
            existing = self.get_profile(profile_id)
            if existing is None:
                raise ValueError(f"环境不存在: id={profile_id}")
            if not updates:
                return existing

            set_sql = ", ".join(f"{col} = ?" for col in updates)
            values = list(updates.values()) + [profile_id]
            with self._conn:
                self._conn.execute(
                    f"UPDATE profiles SET {set_sql} WHERE id = ?",
                    values,
                )
            updated = self.get_profile(profile_id)
            assert updated is not None
            return updated

    def delete_profile(self, profile_id: int) -> bool:
        """Delete a profile by id."""
        with self._lock:
            with self._conn:
                cur = self._conn.execute(
                    "DELETE FROM profiles WHERE id = ?",
                    (profile_id,),
                )
                return cur.rowcount > 0

    def touch_profile_opened(self, profile_id: int) -> None:
        """Update ``last_opened_at`` timestamp for a launched profile."""
        with self._lock:
            with self._conn:
                self._conn.execute(
                    "UPDATE profiles SET last_opened_at = CURRENT_TIMESTAMP WHERE id = ?",
                    (profile_id,),
                )

    # ------------------------------------------------------------------
    # Key-Value App Settings (stored inside encrypted vault.db)
    # ------------------------------------------------------------------

    def get_setting(self, key: str, default: str | None = None) -> str | None:
        """Read a string setting from ``app_settings``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM app_settings WHERE key = ?",
                (str(key),),
            ).fetchone()
            return str(row["value"]) if row is not None else default

    def set_setting(self, key: str, value: str) -> None:
        """Upsert a string setting into ``app_settings``."""
        with self._lock:
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO app_settings (key, value, updated_at)
                    VALUES (?, ?, CURRENT_TIMESTAMP)
                    ON CONFLICT(key) DO UPDATE SET
                        value = excluded.value,
                        updated_at = CURRENT_TIMESTAMP
                    """,
                    (str(key), str(value)),
                )

    def get_all_settings(self) -> dict[str, str]:
        """Return all key-value pairs stored in ``app_settings``."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT key, value FROM app_settings ORDER BY key ASC"
            ).fetchall()
            return {str(r["key"]): str(r["value"]) for r in rows}

    # ------------------------------------------------------------------
    # Backup
    # ------------------------------------------------------------------

    def backup_to(self, dest_path: str | Path) -> str:
        """Create a WAL-consistent online SQLite snapshot at ``dest_path``."""
        target = Path(dest_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            dest_conn = sqlite3.connect(str(target))
            try:
                self._conn.backup(dest_conn)
            finally:
                dest_conn.close()
        return str(target.resolve())


__all__ = ["VaultDB"]
