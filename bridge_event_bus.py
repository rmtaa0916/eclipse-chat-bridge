"""Durable SQLite-backed event bus with recoverable leases and deduplication (P7, F13, D15)."""
from __future__ import annotations

from collections import defaultdict
from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable
import uuid


class EventBus:
    """Persistent internal event bus with idempotent publish and recoverable lease dispatch."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._handlers: dict[str, list[Callable[[dict[str, Any]], None]]] = defaultdict(list)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bridge_events (
                    event_id TEXT PRIMARY KEY,
                    dedupe_key TEXT UNIQUE,
                    objective_id TEXT NOT NULL DEFAULT '',
                    topic TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    lease_expires_at REAL,
                    created_at REAL NOT NULL,
                    acked_at REAL
                )
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(bridge_events)").fetchall()}
            if "lease_expires_at" not in cols:
                conn.execute("ALTER TABLE bridge_events ADD COLUMN lease_expires_at REAL")

    def subscribe(self, topic: str, handler: Callable[[dict[str, Any]], None]) -> None:
        self._handlers[topic].append(handler)

    def publish(
        self,
        topic: str,
        payload: dict[str, Any],
        *,
        objective_id: str = "",
        dedupe_key: str | None = None,
    ) -> str | None:
        """Persist an event. Returns event_id, or None if dedupe_key already exists (D15)."""
        event_id = f"ev-{uuid.uuid4().hex[:12]}"
        now = time.time()
        with closing(self._connect()) as conn, conn:
            if dedupe_key is not None:
                exists = conn.execute(
                    "SELECT 1 FROM bridge_events WHERE dedupe_key = ?",
                    (dedupe_key,),
                ).fetchone()
                if exists:
                    return None
            cur = conn.execute(
                """
                INSERT INTO bridge_events (event_id, dedupe_key, objective_id, topic, payload_json, status, created_at)
                VALUES (?, ?, ?, ?, ?, 'PENDING', ?)
                ON CONFLICT(dedupe_key) DO NOTHING
                """,
                (event_id, dedupe_key, objective_id, topic, json.dumps(payload), now),
            )
            if cur.rowcount != 1:
                return None
        return event_id

    def dispatch_pending(self, *, objective_id: str | None = None, limit: int = 50, lease_ttl: float = 30.0) -> list[str]:
        """Lease pending/expired events, invoke handlers, and ACK only after success (F13)."""
        dispatched: list[str] = []
        now = time.time()
        expires = now + max(0.05, float(lease_ttl))
        with closing(self._connect()) as conn, conn:
            topics = sorted(topic for topic, handlers in self._handlers.items() if handlers)
            if not topics:
                return []
            eligible_where = "(status = 'PENDING' OR (status = 'LEASED' AND lease_expires_at IS NOT NULL AND lease_expires_at < ?))"
            topic_where = "topic IN (" + ",".join("?" for _ in topics) + ")"
            if objective_id is not None:
                rows = conn.execute(
                    f"SELECT * FROM bridge_events WHERE objective_id = ? AND {eligible_where} AND {topic_where} ORDER BY rowid ASC LIMIT ?",
                    (objective_id, now, *topics, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT * FROM bridge_events WHERE {eligible_where} AND {topic_where} ORDER BY rowid ASC LIMIT ?",
                    (now, *topics, max(1, int(limit))),
                ).fetchall()

            claimed_events: list[dict[str, Any]] = []
            for r in rows:
                # I1: Leave events PENDING if no subscriber is registered for their topic.
                if not self._handlers.get(r["topic"]):
                    continue
                cur = conn.execute(
                    f"UPDATE bridge_events SET status = 'LEASED', lease_expires_at = ? WHERE event_id = ? AND {eligible_where}",
                    (expires, r["event_id"], now),
                )
                if cur.rowcount == 1:
                    claimed_events.append(
                        {
                            "event_id": r["event_id"],
                            "objective_id": r["objective_id"],
                            "topic": r["topic"],
                            "payload": json.loads(r["payload_json"]),
                            "created_at": float(r["created_at"]),
                        }
                    )

        for ev in claimed_events:
            for handler in self._handlers.get(ev["topic"], ()):
                handler(ev)
            with closing(self._connect()) as conn, conn:
                conn.execute(
                    "UPDATE bridge_events SET status = 'ACKED', acked_at = ?, lease_expires_at = NULL WHERE event_id = ? AND status = 'LEASED'",
                    (time.time(), ev["event_id"]),
                )
            dispatched.append(ev["event_id"])
        return dispatched

    def list_events(self, *, objective_id: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if objective_id is not None:
            clauses.append("objective_id = ?")
            params.append(objective_id)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"SELECT * FROM bridge_events {where} ORDER BY rowid ASC",
                params,
            ).fetchall()
        return [
            {
                "event_id": r["event_id"],
                "dedupe_key": r["dedupe_key"],
                "objective_id": r["objective_id"],
                "topic": r["topic"],
                "payload": json.loads(r["payload_json"]),
                "status": r["status"],
                "created_at": float(r["created_at"]),
                "acked_at": r["acked_at"],
            }
            for r in rows
        ]
