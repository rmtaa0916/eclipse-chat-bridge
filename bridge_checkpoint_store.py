"""Persistent working memory and durable checkpoint store (P4 & P9)."""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import time
from typing import Any

MEMORY_CATEGORIES = frozenset({
    "objective",
    "operational",
    "task",
    "evidence",
    "failure",
    "decision",
})


class CheckpointStore:
    """Durable working memory + checkpoint recovery store separate from chat history."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS working_memory (
                    objective_id TEXT NOT NULL,
                    category TEXT NOT NULL,
                    mem_key TEXT NOT NULL,
                    value_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (objective_id, category, mem_key)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoints (
                    objective_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    artifact_hash TEXT NOT NULL,
                    receipt_delivered INTEGER NOT NULL DEFAULT 0,
                    payload_json TEXT NOT NULL,
                    attempt_id TEXT,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (objective_id, task_id)
                )
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(checkpoints)").fetchall()}
            if "attempt_id" not in cols:
                conn.execute("ALTER TABLE checkpoints ADD COLUMN attempt_id TEXT")

    def put_memory(self, objective_id: str, category: str, key: str, value: Any) -> None:
        if category not in MEMORY_CATEGORIES:
            raise ValueError(f"Unknown memory category: {category}")
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO working_memory (objective_id, category, mem_key, value_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(objective_id, category, mem_key) DO UPDATE SET
                    value_json = excluded.value_json,
                    updated_at = excluded.updated_at
                """,
                (objective_id, category, key, json.dumps(value), now),
            )

    def get_memory(self, objective_id: str, category: str | None = None) -> dict[str, Any]:
        with closing(self._connect()) as conn:
            if category is not None:
                rows = conn.execute(
                    "SELECT category, mem_key, value_json FROM working_memory WHERE objective_id = ? AND category = ?",
                    (objective_id, category),
                ).fetchall()
                return {r["mem_key"]: json.loads(r["value_json"]) for r in rows}
            rows = conn.execute(
                "SELECT category, mem_key, value_json FROM working_memory WHERE objective_id = ?",
                (objective_id,),
            ).fetchall()
        grouped: dict[str, dict[str, Any]] = {c: {} for c in MEMORY_CATEGORIES}
        for r in rows:
            grouped.setdefault(r["category"], {})[r["mem_key"]] = json.loads(r["value_json"])
        return grouped

    def save_checkpoint(
        self,
        objective_id: str,
        task_id: str,
        *,
        phase: str,
        payload: dict[str, Any],
        receipt_delivered: bool = False,
        attempt_id: str | None = None,
    ) -> str:
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                INSERT INTO checkpoints (
                    objective_id, task_id, phase, artifact_hash, receipt_delivered, payload_json, attempt_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(objective_id, task_id) DO UPDATE SET
                    phase = excluded.phase,
                    artifact_hash = excluded.artifact_hash,
                    receipt_delivered = excluded.receipt_delivered,
                    payload_json = excluded.payload_json,
                    attempt_id = excluded.attempt_id,
                    updated_at = excluded.updated_at
                """,
                (objective_id, task_id, phase, digest, 1 if receipt_delivered else 0, json.dumps(payload), attempt_id, now),
            )
        return digest

    def invalidate_checkpoint(self, objective_id: str, task_id: str, *, attempt_id: str) -> bool:
        """Invalidate a checkpoint written by a specific stale attempt (F9)."""
        now = time.time()
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "UPDATE checkpoints SET phase = 'STALE_REJECTED', updated_at = ? WHERE objective_id = ? AND task_id = ? AND attempt_id = ?",
                (now, objective_id, task_id, attempt_id),
            )
        return cur.rowcount == 1

    def save_checkpoint_if_owner(
        self,
        objective_id: str,
        task_id: str,
        *,
        phase: str,
        payload: dict[str, Any],
        worker_id: str | None,
        attempt_id: str | None,
        receipt_delivered: bool = False,
    ) -> bool:
        """Transactionally verify task ownership and persist checkpoint in one SQLite txn (H3)."""
        if not worker_id or not attempt_id:
            return False
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()[:16]
        conn = self._connect()
        conn.isolation_level = None
        try:
            conn.execute("BEGIN IMMEDIATE")
            now = time.time()
            row = conn.execute(
                """
                SELECT 1 FROM task_nodes
                WHERE objective_id = ? AND task_id = ? AND status = 'RUNNING'
                  AND worker_id = ? AND attempt_id = ? AND lease_expires_at >= ?
                """,
                (objective_id, task_id, worker_id, attempt_id, now),
            ).fetchone()
            if not row:
                conn.execute("ROLLBACK")
                return False
            conn.execute(
                """
                INSERT INTO checkpoints (
                    objective_id, task_id, phase, artifact_hash, receipt_delivered, payload_json, attempt_id, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(objective_id, task_id) DO UPDATE SET
                    phase = excluded.phase,
                    artifact_hash = excluded.artifact_hash,
                    receipt_delivered = excluded.receipt_delivered,
                    payload_json = excluded.payload_json,
                    attempt_id = excluded.attempt_id,
                    updated_at = excluded.updated_at
                """,
                (objective_id, task_id, phase, digest, 1 if receipt_delivered else 0, json.dumps(payload), attempt_id, now),
            )
            conn.execute("COMMIT")
            return True
        except Exception:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            conn.close()

    def finalize_verified_checkpoint(
        self, objective_id: str, task_id: str, *, attempt_id: str | None,
        worker_id: str | None = None, recovered: bool = False,
    ) -> bool:
        """Atomically persist task status, receipt and evidence for the verified attempt."""
        if not attempt_id or (not recovered and not worker_id):
            return False
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                """SELECT t.status, t.worker_id, t.attempt_id, c.attempt_id AS cp_attempt,
                          c.phase, c.receipt_delivered, c.payload_json, c.artifact_hash,
                          o.status AS objective_status
                   FROM task_nodes t JOIN checkpoints c
                     ON c.objective_id=t.objective_id AND c.task_id=t.task_id
                   JOIN objectives o ON o.objective_id=t.objective_id
                   WHERE t.objective_id=? AND t.task_id=?""",
                (objective_id, task_id),
            ).fetchone()
            if not row or row["attempt_id"] != attempt_id or row["cp_attempt"] != attempt_id:
                return False
            if row["phase"] != "VERIFIED_PENDING_RECEIPT":
                return False
            if row["receipt_delivered"]:
                return row["status"] == "VERIFIED"
            if row["objective_status"] != "ACTIVE" or row["status"] not in {"RUNNING", "VERIFIED"}:
                return False
            if not recovered and row["worker_id"] != worker_id:
                return False
            receipt = json.loads(row["payload_json"])
            if not isinstance(receipt, dict) or receipt.get("ok") is not True:
                return False
            if recovered:
                receipt = {**receipt, "recovered": True, "artifact_hash": row["artifact_hash"]}
            data = json.dumps(receipt)
            conn.execute(
                """UPDATE task_nodes SET status='VERIFIED', receipt_json=?, worker_id=NULL,
                          lease_expires_at=NULL, updated_at=?
                   WHERE objective_id=? AND task_id=? AND attempt_id=?""",
                (data, now, objective_id, task_id, attempt_id),
            )
            conn.execute(
                """INSERT INTO working_memory(objective_id,category,mem_key,value_json,updated_at)
                   VALUES(?, 'evidence', ?, ?, ?)
                   ON CONFLICT(objective_id,category,mem_key) DO UPDATE SET
                       value_json=excluded.value_json, updated_at=excluded.updated_at""",
                (objective_id, f"receipt:{task_id}", data, now),
            )
            conn.execute(
                """UPDATE checkpoints SET receipt_delivered=1, updated_at=?
                   WHERE objective_id=? AND task_id=? AND attempt_id=?""",
                (now, objective_id, task_id, attempt_id),
            )
        return True

    def mark_receipt_delivered(self, objective_id: str, task_id: str) -> None:
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE checkpoints SET receipt_delivered = 1, updated_at = ? WHERE objective_id = ? AND task_id = ?",
                (now, objective_id, task_id),
            )

    def get_checkpoint(self, objective_id: str, task_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM checkpoints WHERE objective_id = ? AND task_id = ?",
                (objective_id, task_id),
            ).fetchone()
        if not row:
            return None
        return {
            "objective_id": row["objective_id"],
            "task_id": row["task_id"],
            "phase": row["phase"],
            "artifact_hash": row["artifact_hash"],
            "receipt_delivered": bool(row["receipt_delivered"]),
            "payload": json.loads(row["payload_json"]),
            "attempt_id": row["attempt_id"],
            "updated_at": float(row["updated_at"]),
        }

    def list_pending_receipts(self, objective_id: str) -> list[dict[str, Any]]:
        """Return verified checkpoints whose receipt was not yet delivered (F1 & P9)."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT * FROM checkpoints WHERE objective_id = ? AND phase = 'VERIFIED_PENDING_RECEIPT' AND receipt_delivered = 0",
                (objective_id,),
            ).fetchall()
        return [
            {
                "objective_id": r["objective_id"],
                "task_id": r["task_id"],
                "phase": r["phase"],
                "artifact_hash": r["artifact_hash"],
                "payload": json.loads(r["payload_json"]),
            }
            for r in rows
        ]
