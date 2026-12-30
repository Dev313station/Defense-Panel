"""SQLite storage for normalized events, source status and posture snapshots."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

from . import config

_lock = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fp TEXT UNIQUE NOT NULL,
    ts TEXT NOT NULL,
    ingested_at TEXT NOT NULL,
    source TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    title TEXT NOT NULL,
    summary TEXT NOT NULL,
    title_en TEXT,
    summary_en TEXT,
    entity TEXT,
    insight_key TEXT,
    raw TEXT NOT NULL,
    ack INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity);

CREATE TABLE IF NOT EXISTS source_status (
    name TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    detail_en TEXT,
    last_poll TEXT,
    last_event_ts TEXT
);

CREATE TABLE IF NOT EXISTS posture (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    updated_at TEXT NOT NULL,
    payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    config.DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(config.DB_FILE), timeout=10, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=10000")
    return con


# Columns added after v1.0.0; older databases get them via ALTER TABLE in init_db.
_EVENT_MIGRATIONS = (
    ("title_en", "ALTER TABLE events ADD COLUMN title_en TEXT"),
    ("summary_en", "ALTER TABLE events ADD COLUMN summary_en TEXT"),
)


_SOURCE_STATUS_MIGRATIONS = (
    ("detail_en", "ALTER TABLE source_status ADD COLUMN detail_en TEXT"),
)


def _migrate(con: sqlite3.Connection) -> None:
    cols = {r["name"] for r in con.execute("PRAGMA table_info(events)").fetchall()}
    for name, ddl in _EVENT_MIGRATIONS:
        if name not in cols:
            con.execute(ddl)
    st_cols = {r["name"] for r in con.execute("PRAGMA table_info(source_status)").fetchall()}
    for name, ddl in _SOURCE_STATUS_MIGRATIONS:
        if name not in st_cols:
            con.execute(ddl)


def init_db() -> None:
    with _lock:
        con = connect()
        try:
            con.executescript(SCHEMA)
            _migrate(con)
            con.commit()
        finally:
            con.close()


def insert_event(ev: dict[str, Any]) -> bool:
    """Insert a normalized event. Returns False if it was a duplicate fingerprint."""
    with _lock:
        con = connect()
        try:
            cur = con.execute(
                """INSERT OR IGNORE INTO events
                   (fp, ts, ingested_at, source, severity, rule_id, title, summary,
                    title_en, summary_en, entity, insight_key, raw)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    ev["fp"], ev["ts"], _now(), ev["source"], ev["severity"], ev["rule_id"],
                    ev["title"], ev["summary"], ev.get("title_en"), ev.get("summary_en"),
                    ev.get("entity"), ev.get("insight_key"),
                    ev["raw"] if isinstance(ev["raw"], str) else json.dumps(ev["raw"], ensure_ascii=False),
                ),
            )
            con.commit()
            return cur.rowcount > 0
        finally:
            con.close()


def _row_to_event(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["ack"] = bool(d["ack"])
    try:
        d["raw_parsed"] = json.loads(d["raw"])
    except (ValueError, TypeError):
        d["raw_parsed"] = None
    return d


_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _where(
    *, source: str | None = None, severity: str | None = None, q: str | None = None,
    ack: str | None = None, min_severity: str | None = None,
) -> tuple[str, list[Any]]:
    where: list[str] = []
    args: list[Any] = []
    if source:
        where.append("source = ?")
        args.append(source)
    if severity:
        where.append("severity = ?")
        args.append(severity)
    if min_severity in _SEVERITY_ORDER:
        allowed = _SEVERITY_ORDER[: _SEVERITY_ORDER.index(min_severity) + 1]
        where.append(f"severity IN ({','.join('?' for _ in allowed)})")
        args.extend(allowed)
    if ack in ("0", "1"):
        where.append("ack = ?")
        args.append(int(ack))
    if q:
        where.append(
            "(title LIKE ? OR summary LIKE ? OR title_en LIKE ? OR summary_en LIKE ?"
            " OR entity LIKE ? OR rule_id LIKE ? OR raw LIKE ?)"
        )
        args.extend([f"%{q}%"] * 7)
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    return clause, args


def list_events(
    *, source: str | None = None, severity: str | None = None, q: str | None = None,
    ack: str | None = None, min_severity: str | None = None,
    limit: int = 50, offset: int = 0,
) -> tuple[int, list[dict[str, Any]]]:
    clause, args = _where(source=source, severity=severity, q=q, ack=ack, min_severity=min_severity)
    with _lock:
        con = connect()
        try:
            total = con.execute(f"SELECT COUNT(*) FROM events{clause}", args).fetchone()[0]
            rows = con.execute(
                f"SELECT * FROM events{clause} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
                [*args, max(1, min(limit, 500)), max(0, offset)],
            ).fetchall()
            return total, [_row_to_event(r) for r in rows]
        finally:
            con.close()


def get_event(event_id: int) -> dict[str, Any] | None:
    with _lock:
        con = connect()
        try:
            r = con.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
            return _row_to_event(r) if r else None
        finally:
            con.close()


def set_ack(event_id: int, ack: bool) -> bool:
    with _lock:
        con = connect()
        try:
            cur = con.execute("UPDATE events SET ack = ? WHERE id = ?", (int(ack), event_id))
            con.commit()
            return cur.rowcount > 0
        finally:
            con.close()


def ack_all(
    *, source: str | None = None, severity: str | None = None, q: str | None = None,
    min_severity: str | None = None,
) -> int:
    """Mark every matching open event as acknowledged; returns the number changed."""
    clause, args = _where(source=source, severity=severity, q=q, ack="0", min_severity=min_severity)
    with _lock:
        con = connect()
        try:
            cur = con.execute(f"UPDATE events SET ack = 1{clause}", args)
            con.commit()
            return cur.rowcount
        finally:
            con.close()


def set_last_event_ts(name: str, ts: str) -> None:
    """Record the timestamp of the newest event seen for a source."""
    if not name or not ts:
        return
    with _lock:
        con = connect()
        try:
            con.execute(
                """INSERT INTO source_status(name, state, detail, last_poll, last_event_ts)
                   VALUES (?, 'ok', '', ?, ?)
                   ON CONFLICT(name) DO UPDATE SET last_event_ts=excluded.last_event_ts""",
                (name, _now(), ts),
            )
            con.commit()
        finally:
            con.close()


def counts_by(field: str, hours: int = 24 * 7, ack: bool | None = None) -> dict[str, int]:
    """Count events by severity/source. Pass ack=False for open (unacknowledged) only."""
    if field not in ("severity", "source"):
        raise ValueError(field)
    since = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat(timespec="seconds")
    q = f"SELECT {field} AS k, COUNT(*) AS n FROM events WHERE ts >= ?"
    args: list[Any] = [since]
    if ack is not None:
        q += " AND ack = ?"
        args.append(int(bool(ack)))
    q += f" GROUP BY {field}"
    with _lock:
        con = connect()
        try:
            rows = con.execute(q, args).fetchall()
            return {r["k"]: r["n"] for r in rows}
        finally:
            con.close()


def histogram(hours: int = 24, buckets: int = 24, source: str | None = None) -> list[dict[str, Any]]:
    """Hourly event counts for the last `hours` hours, oldest first, zero-filled."""
    now = datetime.now(timezone.utc).replace(minute=0, second=0, microsecond=0)
    start = now - timedelta(hours=hours - 1)
    q = "SELECT ts, severity FROM events WHERE ts >= ?"
    args: list[Any] = [start.isoformat(timespec="seconds")]
    if source:
        q += " AND source = ?"
        args.append(source)
    with _lock:
        con = connect()
        try:
            rows = con.execute(q, args).fetchall()
        finally:
            con.close()
    idx = {start + timedelta(hours=i): i for i in range(hours)}
    out = [{"t": (start + timedelta(hours=i)).isoformat(timespec="seconds"), "n": 0, "high": 0} for i in range(hours)]
    for r in rows:
        try:
            t = datetime.fromisoformat(r["ts"].replace("Z", "+00:00")).astimezone(timezone.utc).replace(minute=0, second=0, microsecond=0)
        except ValueError:
            continue
        i = idx.get(t)
        if i is not None:
            out[i]["n"] += 1
            if r["severity"] in ("critical", "high"):
                out[i]["high"] += 1
    return out


def recent_events(limit: int = 10) -> list[dict[str, Any]]:
    _, items = list_events(limit=limit)
    return items


def prune(retention_days: int | None = None) -> int:
    days = retention_days if retention_days is not None else config.RETENTION_DAYS
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")
    with _lock:
        con = connect()
        try:
            cur = con.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            con.commit()
            return cur.rowcount
        finally:
            con.close()


def set_source_status(
    name: str, state: str, detail: str = "", *, detail_en: str | None = None, last_event_ts: str | None = None
) -> None:
    with _lock:
        con = connect()
        try:
            prev = con.execute("SELECT last_event_ts FROM source_status WHERE name = ?", (name,)).fetchone()
            ev_ts = last_event_ts if last_event_ts is not None else (prev["last_event_ts"] if prev else None)
            con.execute(
                """INSERT INTO source_status(name, state, detail, detail_en, last_poll, last_event_ts)
                   VALUES (?,?,?,?,?,?)
                   ON CONFLICT(name) DO UPDATE SET state=excluded.state, detail=excluded.detail,
                     detail_en=excluded.detail_en, last_poll=excluded.last_poll,
                     last_event_ts=excluded.last_event_ts""",
                (name, state, detail, detail_en, _now(), ev_ts),
            )
            con.commit()
        finally:
            con.close()


def get_source_status() -> list[dict[str, Any]]:
    with _lock:
        con = connect()
        try:
            rows = con.execute("SELECT * FROM source_status ORDER BY name").fetchall()
            return [dict(r) for r in rows]
        finally:
            con.close()


def set_posture(payload: dict[str, Any]) -> None:
    with _lock:
        con = connect()
        try:
            con.execute(
                """INSERT INTO posture(id, updated_at, payload) VALUES (1, ?, ?)
                   ON CONFLICT(id) DO UPDATE SET updated_at=excluded.updated_at, payload=excluded.payload""",
                (_now(), json.dumps(payload, ensure_ascii=False)),
            )
            con.commit()
        finally:
            con.close()


def get_posture() -> dict[str, Any] | None:
    with _lock:
        con = connect()
        try:
            r = con.execute("SELECT updated_at, payload FROM posture WHERE id = 1").fetchone()
            if not r:
                return None
            return {"updated_at": r["updated_at"], **json.loads(r["payload"])}
        finally:
            con.close()


def kv_set(k: str, v: Any) -> None:
    with _lock:
        con = connect()
        try:
            con.execute(
                "INSERT INTO kv(k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                (k, json.dumps(v, ensure_ascii=False)),
            )
            con.commit()
        finally:
            con.close()


def kv_get(k: str, default: Any = None) -> Any:
    with _lock:
        con = connect()
        try:
            r = con.execute("SELECT v FROM kv WHERE k = ?", (k,)).fetchone()
            return json.loads(r["v"]) if r else default
        finally:
            con.close()


def iter_since(field: str, since: str) -> Iterable[dict[str, Any]]:
    with _lock:
        con = connect()
        try:
            rows = con.execute(f"SELECT * FROM events WHERE {field} >= ?", (since,)).fetchall()
        finally:
            con.close()
    return (dict(r) for r in rows)
