"""Durable, bounded delivery of agentic decision notifications.

Telegram does not offer an idempotency key for sendMessage. A lost response or
expired sending lease is therefore UNCERTAIN, not an instruction to send again.
"""
from __future__ import annotations

from contextlib import closing
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable
import uuid


class DecisionOutbox:
    BACKOFF = (30, 120, 300)
    SEND_LEASE_SEC = 30

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        with closing(self._connect()) as conn, conn:
            self.ensure_schema(conn)

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    @staticmethod
    def ensure_schema(conn):
        conn.execute("""
            CREATE TABLE IF NOT EXISTS decision_outbox (
                decision_id TEXT NOT NULL,
                stage TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                next_at REAL NOT NULL,
                lease_until REAL,
                claim_token TEXT,
                last_reason TEXT,
                telegram_bot_id INTEGER,
                telegram_chat_id INTEGER,
                telegram_message_id INTEGER,
                PRIMARY KEY (decision_id, stage)
            )
        """)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(decision_outbox)")}
        for col in ("telegram_bot_id", "telegram_chat_id", "telegram_message_id"):
            if col not in cols:
                conn.execute(f"ALTER TABLE decision_outbox ADD COLUMN {col} INTEGER")
        conn.execute("""CREATE INDEX IF NOT EXISTS decision_outbox_due
                        ON decision_outbox(status, next_at)""")

    @staticmethod
    def enqueue(conn, decision_id: str, stage: str, message: str):
        if stage not in {"waiting", "choices"} or not message:
            raise ValueError("invalid decision delivery")
        conn.execute("""
            INSERT INTO decision_outbox(decision_id,stage,message,next_at)
            VALUES(?,?,?,?) ON CONFLICT(decision_id,stage) DO NOTHING
        """, (decision_id, stage, message, time.time()))

    def get(self, decision_id: str, stage: str):
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM decision_outbox WHERE decision_id=? AND stage=?",
                               (decision_id, stage)).fetchone()
        return dict(row) if row else None

    def deliver(self, decision_id: str, stage: str, send_fn: Callable[[str], Any],
                *, now: float | None = None,
                checkpoint_current: Callable[[str, str], bool] | None = None,
                scope_guard: Callable[[], bool] | None = None) -> str:
        clock = time.time() if now is None else now
        token = uuid.uuid4().hex
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                return "SCOPE_REVOKED"
            row = conn.execute("SELECT * FROM decision_outbox WHERE decision_id=? AND stage=?",
                               (decision_id, stage)).fetchone()
            if row is None:
                return "MISSING"
            status = row["status"]
            if status == "SENDING":
                if row["lease_until"] is not None and row["lease_until"] <= clock:
                    conn.execute("""UPDATE decision_outbox SET status='UNCERTAIN',
                                    last_reason='sending_lease_expired'
                                    WHERE decision_id=? AND stage=? AND status='SENDING'""",
                                 (decision_id, stage))
                    return "UNCERTAIN"
                return status
            if status not in {"PENDING", "RETRY"} or row["next_at"] > clock:
                return status
            dec = conn.execute("""SELECT d.status,d.objective_id,d.checkpoint_hash,o.status AS objective_status
                                  FROM decision_journal d LEFT JOIN objectives o
                                  ON o.objective_id=d.objective_id WHERE d.decision_id=?""",
                               (decision_id,)).fetchone()
            expected = "WAITING_AI_SESSION" if stage == "waiting" else "PENDING"
            stale = (dec is None or dec["status"] != expected or dec["objective_status"] != "ACTIVE")
            if not stale and checkpoint_current is not None:
                stale = not checkpoint_current(dec["objective_id"], dec["checkpoint_hash"])
            if stale:
                conn.execute("""UPDATE decision_outbox SET status='CANCELLED',
                                last_reason='decision_no_longer_current'
                                WHERE decision_id=? AND stage=?""", (decision_id, stage))
                return "CANCELLED"
            attempts = row["attempts"] + 1
            conn.execute("""UPDATE decision_outbox SET status='SENDING',attempts=?,
                            lease_until=?,claim_token=? WHERE decision_id=? AND stage=?""",
                         (attempts, clock + self.SEND_LEASE_SEC, token, decision_id, stage))
            message = row["message"]
        try:
            outcome = send_fn(message)
        except Exception:
            outcome = None
        completed = time.time() if now is None else now
        receipt = (outcome if isinstance(outcome, dict) and outcome.get("ok") is True
                   and all(type(outcome.get(k)) is int and outcome[k] > 0
                           for k in ("bot_id", "chat_id", "message_id")) else None)
        if outcome is True or receipt is not None:
            status, reason, next_at = "SENT", "confirmed", completed
        elif outcome is False and attempts <= len(self.BACKOFF):
            status, reason, next_at = "RETRY", "definitely_not_sent", completed + self.BACKOFF[attempts-1]
        elif outcome is False:
            status, reason, next_at = "EXHAUSTED", "retry_budget_exhausted", completed
        else:
            status, reason, next_at = "UNCERTAIN", "delivery_not_confirmed", completed
        with closing(self._connect()) as conn, conn:
            cur = conn.execute("""UPDATE decision_outbox SET status=?,next_at=?,last_reason=?,
                                  lease_until=NULL,claim_token=NULL,
                                  telegram_bot_id=?,telegram_chat_id=?,telegram_message_id=?
                                  WHERE decision_id=? AND stage=? AND status='SENDING' AND claim_token=?""",
                               (status, next_at, reason,
                                receipt["bot_id"] if receipt else None,
                                receipt["chat_id"] if receipt else None,
                                receipt["message_id"] if receipt else None,
                                decision_id, stage, token))
            if cur.rowcount != 1:
                return "UNCERTAIN"
        return status

    def retry_due(self, send_fn: Callable[[str], Any], *, limit: int = 2,
                  now: float | None = None,
                  checkpoint_current: Callable[[str, str], bool] | None = None,
                  allowed_objectives: frozenset[str] | None = None,
                  scope_guard: Callable[[], bool] | None = None) -> list[dict[str, str]]:
        clock = time.time() if now is None else now
        if (allowed_objectives is not None and not allowed_objectives) or (scope_guard is not None and not scope_guard()):
            return []
        where = "((b.status IN ('PENDING','RETRY') AND b.next_at<=?) OR (b.status='SENDING' AND b.lease_until<=?))"
        params = [clock, clock]
        if allowed_objectives is not None:
            where += " AND d.objective_id IN (" + ",".join("?" for _ in allowed_objectives) + ")"
            params.extend(sorted(allowed_objectives))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                f"""SELECT b.decision_id,b.stage FROM decision_outbox b
                    JOIN decision_journal d ON d.decision_id=b.decision_id
                    WHERE {where} ORDER BY b.next_at LIMIT ?""",
                (*params, max(0, min(int(limit), 8)))).fetchall()
        return [{"decision_id": r["decision_id"], "stage": r["stage"],
                 "status": self.deliver(r["decision_id"], r["stage"], send_fn,
                                        now=now, checkpoint_current=checkpoint_current,
                                        scope_guard=scope_guard)}
                for r in rows]
