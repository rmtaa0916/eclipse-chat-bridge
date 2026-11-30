"""Durable SQLite-backed event bus with deduplication and replay protection (P7, D15)."""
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
    """Persistent internal event bus with idempotent publish and exactly-once dispatch."""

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
                    created_at REAL NOT NULL,
                    acked_at REAL
                )
                """
            )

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

    def dispatch_pending(self, *, objective_id: str | None = None, limit: int = 50) -> list[str]:
        """Claim and acknowledge pending events atomically before invoking subscribers (D15)."""
        dispatched: list[str] = []
        now = time.time()
        with closing(self._connect()) as conn, conn:
            if objective_id is not None:
                rows = conn.execute(
                    "SELECT * FROM bridge_events WHERE objective_id = ? AND status = 'PENDING' ORDER BY rowid ASC LIMIT ?",
                    (objective_id, max(1, int(limit))),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM bridge_events WHERE status = 'PENDING' ORDER BY rowid ASC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()

            claimed_events: list[dict[str, Any]] = []
            for r in rows:
                cur = conn.execute(
                    "UPDATE bridge_events SET status = 'ACKED', acked_at = ? WHERE event_id = ? AND status = 'PENDING'",
                    (now, r["event_id"]),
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
