"""SQLite persistence layer for hunting logs, drop history, and market price tracking."""

from __future__ import annotations

import datetime
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any, Sequence

from core.events import CombatEvent, DropEvent, MarketEvent, PacketEvent


class DatabaseManager:
    """Thread-safe SQLite repository with WAL mode for low-latency event persistence."""

    def __init__(self, db_path: str | Path = "data/gersang_utility.db") -> None:
        self._path = Path(db_path)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._init_db()

    @property
    def path(self) -> Path:
        return self._path

    def _init_db(self) -> None:
        if str(self._path) != ":memory:":
            self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS combat_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    opcode INTEGER NOT NULL,
                    damage INTEGER NOT NULL,
                    exp_gained INTEGER NOT NULL,
                    gold_gained INTEGER NOT NULL,
                    is_critical INTEGER NOT NULL,
                    source_name TEXT NOT NULL,
                    target_name TEXT NOT NULL,
                    skill_name TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS drop_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    opcode INTEGER NOT NULL,
                    item_id INTEGER NOT NULL,
                    item_name TEXT NOT NULL,
                    quantity INTEGER NOT NULL,
                    unit_value INTEGER NOT NULL,
                    total_value INTEGER NOT NULL,
                    monster_name TEXT NOT NULL,
                    rarity TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS market_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    opcode INTEGER NOT NULL,
                    item_id INTEGER NOT NULL,
                    item_name TEXT NOT NULL,
                    unit_price INTEGER NOT NULL,
                    quantity INTEGER NOT NULL,
                    seller_name TEXT NOT NULL,
                    market_action TEXT NOT NULL,
                    server_name TEXT NOT NULL
                );
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_market_item_ts ON market_logs (item_name, timestamp DESC);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_drop_ts ON drop_logs (timestamp DESC);"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS hunting_sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at REAL NOT NULL,
                    ended_at REAL NOT NULL,
                    session_date TEXT NOT NULL,
                    hunting_ground TEXT NOT NULL DEFAULT '',
                    elapsed_sec REAL NOT NULL,
                    battle_count INTEGER NOT NULL,
                    kill_count INTEGER NOT NULL,
                    total_exp INTEGER NOT NULL,
                    exp_per_hour REAL NOT NULL,
                    total_gold INTEGER NOT NULL,
                    total_drop_value INTEGER NOT NULL,
                    total_revenue INTEGER NOT NULL,
                    revenue_per_hour REAL NOT NULL,
                    unit_exp_json TEXT NOT NULL DEFAULT '[]',
                    drops_json TEXT NOT NULL DEFAULT '[]',
                    session_uid TEXT NOT NULL DEFAULT ''
                );
                """
            )
            # Safe schema migration for existing DB files without session_uid
            cols = {str(r["name"]) for r in cur.execute("PRAGMA table_info(hunting_sessions)").fetchall()}
            if "session_uid" not in cols:
                cur.execute("ALTER TABLE hunting_sessions ADD COLUMN session_uid TEXT NOT NULL DEFAULT '';")
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_date ON hunting_sessions (session_date DESC, ended_at DESC);"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_sessions_uid ON hunting_sessions (session_uid);"
            )
            self._conn.commit()

    def save_event(self, event: PacketEvent) -> None:
        self.save_events_batch([event])

    def save_events_batch(self, events: Sequence[PacketEvent]) -> int:
        """Persist a batch of Combat/Drop/Market events in a single transaction."""
        if not events or self._conn is None:
            return 0

        combat_rows: list[tuple[Any, ...]] = []
        drop_rows: list[tuple[Any, ...]] = []
        market_rows: list[tuple[Any, ...]] = []

        for event in events:
            if isinstance(event, CombatEvent):
                combat_rows.append(
                    (
                        event.timestamp,
                        event.opcode,
                        event.damage,
                        event.exp_gained,
                        event.gold_gained,
                        1 if event.is_critical else 0,
                        event.source_name,
                        event.target_name,
                        event.skill_name,
                    )
                )
            elif isinstance(event, DropEvent):
                drop_rows.append(
                    (
                        event.timestamp,
                        event.opcode,
                        event.item_id,
                        event.item_name,
                        event.quantity,
                        event.unit_value,
                        event.total_value,
                        event.monster_name,
                        event.rarity,
                    )
                )
            elif isinstance(event, MarketEvent):
                market_rows.append(
                    (
                        event.timestamp,
                        event.opcode,
                        event.item_id,
                        event.item_name,
                        event.unit_price,
                        event.quantity,
                        event.seller_name,
                        event.market_action,
                        event.server_name,
                    )
                )

        saved = 0
        with self._lock:
            cur = self._conn.cursor()
            if combat_rows:
                cur.executemany(
                    """
                    INSERT INTO combat_logs (
                        timestamp, opcode, damage, exp_gained, gold_gained,
                        is_critical, source_name, target_name, skill_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    combat_rows,
                )
                saved += len(combat_rows)
            if drop_rows:
                cur.executemany(
                    """
                    INSERT INTO drop_logs (
                        timestamp, opcode, item_id, item_name, quantity,
                        unit_value, total_value, monster_name, rarity
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    drop_rows,
                )
                saved += len(drop_rows)
            if market_rows:
                cur.executemany(
                    """
                    INSERT INTO market_logs (
                        timestamp, opcode, item_id, item_name, unit_price,
                        quantity, seller_name, market_action, server_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    market_rows,
                )
                saved += len(market_rows)
            self._conn.commit()
        return saved

    def get_combat_summary(self, since_timestamp: float | None = None) -> dict[str, int]:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.cursor()
            if since_timestamp is None:
                row = cur.execute(
                    """
                    SELECT COUNT(*) AS hits,
                           COALESCE(SUM(damage), 0) AS total_damage,
                           COALESCE(SUM(exp_gained), 0) AS total_exp,
                           COALESCE(SUM(gold_gained), 0) AS total_gold
                    FROM combat_logs
                    """
                ).fetchone()
            else:
                row = cur.execute(
                    """
                    SELECT COUNT(*) AS hits,
                           COALESCE(SUM(damage), 0) AS total_damage,
                           COALESCE(SUM(exp_gained), 0) AS total_exp,
                           COALESCE(SUM(gold_gained), 0) AS total_gold
                    FROM combat_logs
                    WHERE timestamp >= ?
                    """,
                    (since_timestamp,),
                ).fetchone()
            return dict(row) if row is not None else {}

    def get_drop_summary(self, since_timestamp: float | None = None) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.cursor()
            if since_timestamp is None:
                rows = cur.execute(
                    """
                    SELECT item_name,
                           SUM(quantity) AS total_qty,
                           SUM(total_value) AS total_value,
                           MAX(rarity) AS rarity
                    FROM drop_logs
                    GROUP BY item_name
                    ORDER BY total_value DESC, total_qty DESC
                    """
                ).fetchall()
            else:
                rows = cur.execute(
                    """
                    SELECT item_name,
                           SUM(quantity) AS total_qty,
                           SUM(total_value) AS total_value,
                           MAX(rarity) AS rarity
                    FROM drop_logs
                    WHERE timestamp >= ?
                    GROUP BY item_name
                    ORDER BY total_value DESC, total_qty DESC
                    """,
                    (since_timestamp,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_recent_market_prices(
        self,
        item_name: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.cursor()
            if item_name:
                rows = cur.execute(
                    """
                    SELECT * FROM market_logs
                    WHERE item_name LIKE ?
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (f"%{item_name}%", limit),
                ).fetchall()
            else:
                rows = cur.execute(
                    """
                    SELECT * FROM market_logs
                    ORDER BY timestamp DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_item_price_stats(self, item_name: str) -> dict[str, Any] | None:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute(
                """
                SELECT item_name,
                       COUNT(*) AS count,
                       MIN(unit_price) AS min_price,
                       MAX(unit_price) AS max_price,
                       CAST(AVG(unit_price) AS INTEGER) AS avg_price
                FROM market_logs
                WHERE item_name = ?
                """,
                (item_name,),
            ).fetchone()
            if row is None or row["count"] == 0:
                return None
            latest = cur.execute(
                """
                SELECT unit_price, timestamp, market_action
                FROM market_logs
                WHERE item_name = ?
                ORDER BY timestamp DESC
                LIMIT 1
                """,
                (item_name,),
            ).fetchone()
            data = dict(row)
            if latest is not None:
                data["latest_price"] = latest["unit_price"]
                data["last_seen"] = latest["timestamp"]
                data["last_action"] = latest["market_action"]
            return data

    def get_latest_price_by_item_id(self, item_id: int) -> int:
        """Return the most recently observed unit_price for `item_id`, or 0 if unknown."""
        if self._conn is None or item_id <= 0:
            return 0
        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute(
                """
                SELECT unit_price FROM market_logs
                WHERE item_id = ?
                ORDER BY timestamp DESC
                LIMIT 1
                """,
                (item_id,),
            ).fetchone()
            return int(row["unit_price"]) if row is not None else 0

    def get_min_price_by_item_id(self, item_id: int, *, recent_limit: int = 50) -> int:
        """Return the lowest observed Yuk-ui-jeon unit_price among recent listings for `item_id`."""
        if self._conn is None or item_id <= 0:
            return 0
        with self._lock:
            cur = self._conn.cursor()
            row = cur.execute(
                """
                SELECT MIN(unit_price) AS min_price
                FROM (
                    SELECT unit_price FROM market_logs
                    WHERE item_id = ?
                      AND unit_price > 0
                      AND market_action != 'shop'
                      AND server_name NOT IN ('상재가', '상재학습')
                    ORDER BY timestamp DESC
                    LIMIT ?
                )
                """,
                (item_id, int(recent_limit)),
            ).fetchone()
            return int(row["min_price"]) if (row is not None and row["min_price"] is not None) else 0

    # --- Hunting Session History & Calendar Queries ---
    def save_hunting_session(
        self,
        *,
        started_at: float,
        ended_at: float,
        hunting_ground: str,
        elapsed_sec: float,
        battle_count: int,
        kill_count: int,
        total_exp: int,
        exp_per_hour: float,
        total_gold: int,
        total_drop_value: int,
        total_revenue: int,
        revenue_per_hour: float,
        unit_exp: Sequence[dict[str, Any]] = (),
        drops: Sequence[dict[str, Any]] = (),
        session_date: str | None = None,
        session_id: int | None = None,
        session_uid: str = "",
    ) -> int:
        """Persist one hunting session idempotently (UPSERT by session_id / session_uid).

        If a row already exists for `session_id` or non-empty `session_uid`, it is updated
        in-place so pressing Finish/Save repeatedly or repricing items after finishing
        can NEVER create duplicate cumulative rows.
        """
        assert self._conn is not None
        date_str = session_date or datetime.datetime.fromtimestamp(ended_at).strftime("%Y-%m-%d")
        ground = hunting_ground.strip() or "미지정 사냥터"
        unit_json = json.dumps(list(unit_exp), ensure_ascii=False)
        drops_json = json.dumps(list(drops), ensure_ascii=False)
        uid = session_uid.strip()

        with self._lock:
            cur = self._conn.cursor()
            existing_id: int | None = None
            if session_id is not None and int(session_id) > 0:
                row = cur.execute(
                    "SELECT id FROM hunting_sessions WHERE id = ?",
                    (int(session_id),),
                ).fetchone()
                if row is not None:
                    existing_id = int(row["id"])
            if existing_id is None and uid:
                row = cur.execute(
                    "SELECT id FROM hunting_sessions WHERE session_uid = ? ORDER BY id DESC LIMIT 1",
                    (uid,),
                ).fetchone()
                if row is not None:
                    existing_id = int(row["id"])

            if existing_id is not None:
                cur.execute(
                    """
                    UPDATE hunting_sessions
                    SET started_at = ?,
                        ended_at = ?,
                        session_date = ?,
                        hunting_ground = ?,
                        elapsed_sec = ?,
                        battle_count = ?,
                        kill_count = ?,
                        total_exp = ?,
                        exp_per_hour = ?,
                        total_gold = ?,
                        total_drop_value = ?,
                        total_revenue = ?,
                        revenue_per_hour = ?,
                        unit_exp_json = ?,
                        drops_json = ?,
                        session_uid = CASE WHEN ? != '' THEN ? ELSE session_uid END
                    WHERE id = ?
                    """,
                    (
                        float(started_at),
                        float(ended_at),
                        date_str,
                        ground,
                        float(elapsed_sec),
                        int(battle_count),
                        int(kill_count),
                        int(total_exp),
                        float(exp_per_hour),
                        int(total_gold),
                        int(total_drop_value),
                        int(total_revenue),
                        float(revenue_per_hour),
                        unit_json,
                        drops_json,
                        uid,
                        uid,
                        existing_id,
                    ),
                )
                self._conn.commit()
                return existing_id

            cur.execute(
                """
                INSERT INTO hunting_sessions (
                    started_at, ended_at, session_date, hunting_ground,
                    elapsed_sec, battle_count, kill_count,
                    total_exp, exp_per_hour,
                    total_gold, total_drop_value, total_revenue, revenue_per_hour,
                    unit_exp_json, drops_json, session_uid
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    float(started_at),
                    float(ended_at),
                    date_str,
                    ground,
                    float(elapsed_sec),
                    int(battle_count),
                    int(kill_count),
                    int(total_exp),
                    float(exp_per_hour),
                    int(total_gold),
                    int(total_drop_value),
                    int(total_revenue),
                    float(revenue_per_hour),
                    unit_json,
                    drops_json,
                    uid,
                ),
            )
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def deduplicate_hunting_sessions(self) -> int:
        """Remove cumulative-duplicate hunting session rows sharing the same session start/UID.

        When legacy sessions saved the same run multiple times (identical `started_at` within
        1.5 seconds on the same date, or identical `session_uid`), retains only the single most
        complete record (largest elapsed_sec / total_exp / ended_at / id).
        Returns the number of deleted duplicate rows.
        """
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, started_at, ended_at, session_date, elapsed_sec, total_exp, session_uid
                FROM hunting_sessions
                ORDER BY session_date ASC, started_at ASC, id ASC
                """
            ).fetchall()

            groups: list[list[sqlite3.Row]] = []
            uid_map: dict[str, int] = {}

            for r in rows:
                uid = str(r["session_uid"] or "").strip()
                if uid and uid in uid_map:
                    groups[uid_map[uid]].append(r)
                    continue

                placed = False
                for g_idx, grp in enumerate(groups):
                    ref = grp[0]
                    if (
                        str(ref["session_date"]) == str(r["session_date"])
                        and abs(float(ref["started_at"]) - float(r["started_at"])) <= 1.5
                    ):
                        grp.append(r)
                        if uid:
                            uid_map[uid] = g_idx
                        placed = True
                        break
                if not placed:
                    g_idx = len(groups)
                    groups.append([r])
                    if uid:
                        uid_map[uid] = g_idx

            delete_ids: list[int] = []
            for grp in groups:
                if len(grp) <= 1:
                    continue
                keeper = max(
                    grp,
                    key=lambda row: (
                        float(row["elapsed_sec"]),
                        int(row["total_exp"]),
                        float(row["ended_at"]),
                        int(row["id"]),
                    ),
                )
                keeper_id = int(keeper["id"])
                for row in grp:
                    rid = int(row["id"])
                    if rid != keeper_id:
                        delete_ids.append(rid)

            if delete_ids:
                placeholders = ",".join("?" for _ in delete_ids)
                self._conn.execute(
                    f"DELETE FROM hunting_sessions WHERE id IN ({placeholders})",
                    delete_ids,
                )
                self._conn.commit()
            return len(delete_ids)

    def _hydrate_session_row(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        try:
            d["unit_exp"] = json.loads(d.get("unit_exp_json") or "[]")
        except Exception:
            d["unit_exp"] = []
        try:
            d["drops"] = json.loads(d.get("drops_json") or "[]")
        except Exception:
            d["drops"] = []
        return d

    def get_session_dates_in_month(self, year: int, month: int) -> set[str]:
        """Return all `YYYY-MM-DD` dates in `(year, month)` that have saved hunting sessions."""
        assert self._conn is not None
        prefix = f"{year:04d}-{month:02d}-%"
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT DISTINCT session_date
                FROM hunting_sessions
                WHERE session_date LIKE ?
                """,
                (prefix,),
            ).fetchall()
            return {str(r["session_date"]) for r in rows}

    def get_sessions_by_date(self, date_str: str) -> list[dict[str, Any]]:
        """Return all hunting sessions saved on `date_str` (`YYYY-MM-DD`), newest first."""
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM hunting_sessions
                WHERE session_date = ?
                ORDER BY ended_at DESC
                """,
                (date_str,),
            ).fetchall()
            return [self._hydrate_session_row(r) for r in rows]

    def get_recent_sessions(self, limit: int = 50) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM hunting_sessions
                ORDER BY ended_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [self._hydrate_session_row(r) for r in rows]

    def update_hunting_session_ground(self, session_id: int, hunting_ground: str) -> bool:
        assert self._conn is not None
        ground = hunting_ground.strip() or "미지정 사냥터"
        with self._lock:
            cur = self._conn.execute(
                "UPDATE hunting_sessions SET hunting_ground = ? WHERE id = ?",
                (ground, int(session_id)),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def delete_hunting_session(self, session_id: int) -> bool:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.execute(
                "DELETE FROM hunting_sessions WHERE id = ?",
                (int(session_id),),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def get_hunting_ground_comparison(
        self,
        *,
        pinned_unit_name: str = "",
        sort_by: str = "revenue_per_hour",
    ) -> list[dict[str, Any]]:
        """Aggregate saved sessions by hunting_ground (includes starred mercenary cumulative EXP)."""
        assert self._conn is not None
        pinned_low = pinned_unit_name.strip().lower()
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT hunting_ground,
                       COUNT(*) AS session_count,
                       SUM(elapsed_sec) AS total_elapsed_sec,
                       SUM(battle_count) AS total_battles,
                       SUM(total_exp) AS total_exp,
                       SUM(total_revenue) AS total_revenue,
                       CASE
                           WHEN SUM(elapsed_sec) > 0 THEN SUM(total_exp) / (SUM(elapsed_sec) / 3600.0)
                           ELSE 0.0
                       END AS avg_exp_per_hour,
                       CASE
                           WHEN SUM(elapsed_sec) > 0 THEN SUM(total_revenue) / (SUM(elapsed_sec) / 3600.0)
                           ELSE 0.0
                       END AS avg_revenue_per_hour
                FROM hunting_sessions
                GROUP BY hunting_ground
                ORDER BY avg_revenue_per_hour DESC, avg_exp_per_hour DESC
                """
            ).fetchall()

            unit_rows = self._conn.execute(
                "SELECT hunting_ground, unit_exp_json FROM hunting_sessions"
            ).fetchall()

        pinned_totals: dict[str, int] = {}
        pinned_matches: dict[str, int] = {}
        for ur in unit_rows:
            ground = str(ur["hunting_ground"])
            try:
                units = json.loads(ur["unit_exp_json"] or "[]")
            except Exception:
                units = []
            if not isinstance(units, list) or not units:
                continue
            if pinned_low:
                matched_exp = 0
                matched = False
                for u in units:
                    uname = str(u.get("unit_name", "")).lower()
                    if pinned_low in uname:
                        matched_exp += int(u.get("total_exp", 0) or 0)
                        matched = True
                if matched:
                    pinned_totals[ground] = pinned_totals.get(ground, 0) + matched_exp
                    pinned_matches[ground] = pinned_matches.get(ground, 0) + 1
            else:
                top_u = max(units, key=lambda u: int(u.get("total_exp", 0) or 0))
                top_exp = int(top_u.get("total_exp", 0) or 0)
                if top_exp > 0:
                    pinned_totals[ground] = pinned_totals.get(ground, 0) + top_exp
                    pinned_matches[ground] = pinned_matches.get(ground, 0) + 1

        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            ground = str(item["hunting_ground"])
            item["pinned_unit_exp"] = pinned_totals.get(ground, 0)
            item["pinned_unit_matched"] = pinned_matches.get(ground, 0) > 0
            results.append(item)

        if sort_by == "total_revenue":
            results.sort(
                key=lambda d: (
                    int(d.get("total_revenue") or 0),
                    int(d.get("pinned_unit_exp") or 0),
                ),
                reverse=True,
            )
        return results

    # --- Backup Export / Import Helpers ---
    def export_hunting_sessions(self) -> list[dict[str, Any]]:
        """Return all saved hunting sessions in portable JSON-serializable dict form."""
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT started_at, ended_at, session_date, hunting_ground,
                       elapsed_sec, battle_count, kill_count,
                       total_exp, exp_per_hour,
                       total_gold, total_drop_value, total_revenue, revenue_per_hour,
                       unit_exp_json, drops_json, session_uid
                FROM hunting_sessions
                ORDER BY started_at ASC, id ASC
                """
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            try:
                units = json.loads(item.pop("unit_exp_json", "[]") or "[]")
            except Exception:
                units = []
            try:
                drops = json.loads(item.pop("drops_json", "[]") or "[]")
            except Exception:
                drops = []
            item["unit_exp"] = units if isinstance(units, list) else []
            item["drops"] = drops if isinstance(drops, list) else []
            out.append(item)
        return out

    def clear_hunting_sessions(self) -> int:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.execute("DELETE FROM hunting_sessions")
            self._conn.commit()
            return int(cur.rowcount or 0)

    def export_market_logs(self, *, limit: int = 5000) -> list[dict[str, Any]]:
        """Return recent market price observations for portable backup export."""
        assert self._conn is not None
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT timestamp, opcode, item_id, item_name, unit_price,
                       quantity, seller_name, market_action, server_name
                FROM market_logs
                ORDER BY timestamp DESC, id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        return [dict(r) for r in reversed(rows)]

    def clear_market_logs(self) -> int:
        assert self._conn is not None
        with self._lock:
            cur = self._conn.execute("DELETE FROM market_logs")
            self._conn.commit()
            return int(cur.rowcount or 0)

    def import_market_logs(
        self,
        rows: Sequence[dict[str, Any]],
        *,
        merge: bool = True,
    ) -> int:
        """Import market price observations, optionally deduplicating against existing rows."""
        assert self._conn is not None
        if not rows:
            return 0
        with self._lock:
            cur = self._conn.cursor()
            existing: set[tuple[int, int, int, str, str]] = set()
            if merge:
                for r in cur.execute(
                    "SELECT CAST(ROUND(timestamp) AS INTEGER) AS ts, item_id, unit_price, seller_name, market_action FROM market_logs"
                ).fetchall():
                    existing.add(
                        (
                            int(r["ts"]),
                            int(r["item_id"]),
                            int(r["unit_price"]),
                            str(r["seller_name"]),
                            str(r["market_action"]),
                        )
                    )

            to_insert: list[tuple[Any, ...]] = []
            for entry in rows:
                try:
                    ts = float(entry.get("timestamp", 0.0))
                    opcode = int(entry.get("opcode", 0))
                    item_id = int(entry.get("item_id", 0))
                    item_name = str(entry.get("item_name", "") or "")
                    unit_price = int(entry.get("unit_price", 0))
                    quantity = int(entry.get("quantity", 1))
                    seller_name = str(entry.get("seller_name", "") or "")
                    market_action = str(entry.get("market_action", "") or "")
                    server_name = str(entry.get("server_name", "") or "")
                except (TypeError, ValueError):
                    continue
                if unit_price <= 0 and not item_name:
                    continue
                sig = (int(round(ts)), item_id, unit_price, seller_name, market_action)
                if merge and sig in existing:
                    continue
                existing.add(sig)
                to_insert.append(
                    (ts, opcode, item_id, item_name, unit_price, quantity, seller_name, market_action, server_name)
                )

            if to_insert:
                cur.executemany(
                    """
                    INSERT INTO market_logs (
                        timestamp, opcode, item_id, item_name, unit_price,
                        quantity, seller_name, market_action, server_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    to_insert,
                )
                self._conn.commit()
            return len(to_insert)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> DatabaseManager:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()
