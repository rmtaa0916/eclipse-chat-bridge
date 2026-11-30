"""Persistent decision journal with checkpoint-bound staleness protection (D16, D17)."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import time
from typing import Any, Callable
import uuid

from bridge_decision_outbox import DecisionOutbox


class DecisionJournal:
    """Stores pending and resolved contextual decisions tied to checkpoint state."""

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
                CREATE TABLE IF NOT EXISTS decision_journal (
                    decision_id TEXT PRIMARY KEY,
                    objective_id TEXT NOT NULL,
                    checkpoint_hash TEXT NOT NULL,
                    situation TEXT NOT NULL,
                    choices_json TEXT NOT NULL,
                    affected_tasks_json TEXT NOT NULL DEFAULT '[]',
                    recommended_id TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'PENDING',
                    selected_choice_id TEXT,
                    custom_instruction TEXT,
                    created_at REAL NOT NULL,
                    resolved_at REAL
                )
                """
            )
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(decision_journal)").fetchall()}
            if "affected_tasks_json" not in cols:
                conn.execute("ALTER TABLE decision_journal ADD COLUMN affected_tasks_json TEXT NOT NULL DEFAULT '[]'")
            if "renewal_count" not in cols:
                conn.execute("ALTER TABLE decision_journal ADD COLUMN renewal_count INTEGER NOT NULL DEFAULT 0")
            if "replaces_decision_id" not in cols:
                conn.execute("ALTER TABLE decision_journal ADD COLUMN replaces_decision_id TEXT")
            conn.execute("""CREATE TABLE IF NOT EXISTS decision_application_receipts(
                decision_id TEXT PRIMARY KEY, objective_id TEXT NOT NULL,
                selected_choice_id TEXT NOT NULL, outcome TEXT NOT NULL, created_at REAL NOT NULL)""")
            DecisionOutbox.ensure_schema(conn)

    @staticmethod
    def _origin_binding_valid(
        conn: sqlite3.Connection,
        objective_id: str,
        expected_origin_uuid: str | None,
    ) -> bool:
        """Verify expected_origin_uuid inside the caller's BEGIN IMMEDIATE transaction."""
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='working_memory'").fetchone():
            return True
        rebind_row = conn.execute(
            "SELECT value_json FROM working_memory WHERE objective_id=? AND category='objective' AND mem_key='origin_session_rebind'",
            (objective_id,),
        ).fetchone()
        if rebind_row is not None:
            rebind_data = json.loads(rebind_row[0])
            return bool(expected_origin_uuid and expected_origin_uuid == rebind_data.get("to_conv_uuid"))
        if expected_origin_uuid is not None:
            orig_row = conn.execute(
                "SELECT value_json FROM working_memory WHERE objective_id=? AND category='objective' AND mem_key='origin_conv_uuid'",
                (objective_id,),
            ).fetchone()
            if orig_row is not None and json.loads(orig_row[0]) != expected_origin_uuid:
                return False
        return True

    def record_pending(
        self,
        objective_id: str,
        *,
        checkpoint_hash: str,
        situation: str,
        choices: list[dict[str, Any]],
        recommended_id: str,
        affected_task_ids: list[str] | tuple[str, ...] = (),
        decision_id: str | None = None,
        delivery_factory: Callable[[str], str] | None = None,
        scope_guard: Callable[[], bool] | None = None,
        expected_origin_uuid: str | None = None,
    ) -> str:
        decision_id = decision_id or f"dec-{uuid.uuid4().hex[:10]}"
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                raise PermissionError("contextual_scope_revoked")
            if not self._origin_binding_valid(conn, objective_id, expected_origin_uuid):
                raise PermissionError("origin_binding_mismatch")
            cur = conn.execute(
                """
                INSERT INTO decision_journal (
                    decision_id, objective_id, checkpoint_hash, situation, choices_json, affected_tasks_json, recommended_id, status, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
                ON CONFLICT(decision_id) DO NOTHING
                """,
                (
                    decision_id,
                    objective_id,
                    checkpoint_hash,
                    situation,
                    json.dumps(choices),
                    json.dumps(list(affected_task_ids)),
                    recommended_id,
                    now,
                ),
            )
            if cur.rowcount == 1 and delivery_factory is not None:
                DecisionOutbox.enqueue(conn, decision_id, "choices", delivery_factory(decision_id))
        return decision_id

    def get(self, decision_id: str) -> dict[str, Any] | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM decision_journal WHERE decision_id = ?", (decision_id,)).fetchone()
        if not row:
            return None
        return {
            "decision_id": row["decision_id"],
            "objective_id": row["objective_id"],
            "checkpoint_hash": row["checkpoint_hash"],
            "situation": row["situation"],
            "choices": json.loads(row["choices_json"]),
            "affected_task_ids": json.loads(row["affected_tasks_json"] or "[]"),
            "recommended_id": row["recommended_id"],
            "status": row["status"],
            "selected_choice_id": row["selected_choice_id"],
            "custom_instruction": row["custom_instruction"],
            "created_at": float(row["created_at"]),
            "resolved_at": row["resolved_at"],
        }

    def record_waiting_ai(
        self,
        objective_id: str,
        *,
        checkpoint_hash: str,
        context_packet: dict[str, Any],
        decision_id: str | None = None,
        delivery_factory: Callable[[str], str] | None = None,
        scope_guard: Callable[[], bool] | None = None,
    ) -> str:
        """Persist pending decision context when originating AI session is unavailable (I2, E5-F03)."""
        decision_id = decision_id or f"wait-{uuid.uuid4().hex[:10]}"
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                raise PermissionError("contextual_scope_revoked")
            cur = conn.execute(
                """
                INSERT INTO decision_journal (
                    decision_id, objective_id, checkpoint_hash, situation, choices_json, recommended_id, status, created_at
                ) VALUES (?, ?, ?, ?, ?, '', 'WAITING_AI_SESSION', ?)
                ON CONFLICT(decision_id) DO NOTHING
                """,
                (decision_id, objective_id, checkpoint_hash, json.dumps(context_packet), "[]", now),
            )
            if cur.rowcount == 1 and delivery_factory is not None:
                DecisionOutbox.enqueue(conn, decision_id, "waiting", delivery_factory(decision_id))
        return decision_id

    def list_waiting_ai(self, objective_id: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if objective_id is not None:
                rows = conn.execute(
                    "SELECT * FROM decision_journal WHERE objective_id = ? AND status = 'WAITING_AI_SESSION' ORDER BY created_at ASC",
                    (objective_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM decision_journal WHERE status = 'WAITING_AI_SESSION' ORDER BY created_at ASC"
                ).fetchall()
        return [
            {
                "decision_id": r["decision_id"],
                "objective_id": r["objective_id"],
                "checkpoint_hash": r["checkpoint_hash"],
                "context_packet": json.loads(r["situation"]),
                "created_at": float(r["created_at"]),
            }
            for r in rows
        ]

    def promote_waiting_ai(
        self, decision_id: str, *, objective_id: str, checkpoint_hash: str,
        situation: str, choices: list[dict[str, Any]], recommended_id: str,
        affected_task_ids: list[str],
        delivery_text: str | None = None,
        scope_guard: Callable[[], bool] | None = None,
        expected_origin_uuid: str | None = None,
    ) -> bool:
        """Materialize an authorized AI response exactly once on the existing waiting record."""
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                return False
            if not self._origin_binding_valid(conn, objective_id, expected_origin_uuid):
                return False
            cur = conn.execute(
                """UPDATE decision_journal SET situation=?, choices_json=?, affected_tasks_json=?,
                          recommended_id=?, status='PENDING'
                   WHERE decision_id=? AND objective_id=? AND checkpoint_hash=?
                     AND status='WAITING_AI_SESSION'""",
                (situation, json.dumps(choices), json.dumps(affected_task_ids), recommended_id,
                 decision_id, objective_id, checkpoint_hash),
            )
            if cur.rowcount == 1:
                conn.execute("""UPDATE decision_outbox SET status='CANCELLED', last_reason='decision_promoted'
                                WHERE decision_id=? AND stage='waiting' AND status IN ('PENDING','RETRY')""",
                             (decision_id,))
                if delivery_text is not None:
                    DecisionOutbox.enqueue(conn, decision_id, "choices", delivery_text)
        return cur.rowcount == 1

    def resolve(
        self,
        decision_id: str,
        *,
        selected_choice_id: str,
        current_checkpoint_hash: str,
        custom_instruction: str | None = None,
        live_checkpoint: Callable[[str, sqlite3.Connection], str] | None = None,
        on_resolved: Callable[[sqlite3.Connection, sqlite3.Row], dict[str, Any]] | None = None,
        authorize: Callable[[sqlite3.Connection, sqlite3.Row], bool] | None = None,
    ) -> dict[str, Any]:
        """Resolve a pending decision iff checkpoint_hash still matches current state (D16)."""
        now = time.time()
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT * FROM decision_journal WHERE decision_id = ?", (decision_id,)).fetchone()
            if not row:
                raise KeyError(f"Unknown decision: {decision_id}")
            if row["status"] != "PENDING":
                return {"accepted": False, "status": row["status"], "reason": "already_resolved"}
            if authorize is not None and not authorize(conn, row):
                return {"accepted": False, "reason": "decision_scope_or_delivery_unverified"}
            presented_ids = {str(c.get("id")) for c in json.loads(row["choices_json"])}
            if selected_choice_id not in presented_ids:
                return {"accepted": False, "status": "INVALID_CHOICE", "reason": "choice_not_presented"}
            authoritative = live_checkpoint(row["objective_id"], conn) if live_checkpoint else current_checkpoint_hash
            if row["checkpoint_hash"] != current_checkpoint_hash or row["checkpoint_hash"] != authoritative:
                conn.execute(
                    "UPDATE decision_journal SET status = 'STALE_REJECTED', resolved_at = ? WHERE decision_id = ? AND status = 'PENDING'",
                    (now, decision_id),
                )
                return {"accepted": False, "status": "STALE_REJECTED", "reason": "checkpoint_changed"}
            if authorize is not None and not authorize(conn,row):
                return {"accepted":False,"reason":"decision_scope_or_delivery_unverified"}
            cur = conn.execute(
                """
                UPDATE decision_journal
                SET status = 'RESOLVED', selected_choice_id = ?, custom_instruction = ?, resolved_at = ?
                WHERE decision_id = ? AND status = 'PENDING'
                """,
                (selected_choice_id, custom_instruction, now, decision_id),
            )
            if cur.rowcount != 1:
                return {"accepted": False, "status": "CONFLICT", "reason": "concurrent_resolution"}
            extra = on_resolved(conn, row) if on_resolved else {}
        return {"accepted": True, "status": "RESOLVED", "selected_choice_id": selected_choice_id, **extra}

    def renew_expired(self, *, live_checkpoint, allowed_objectives, now=None, limit=2, scope_guard=None):
        """Atomically retire a confirmed expired decision and issue a fresh ID.
        Never replay an uncertain send, transfer an approval, or reuse a stale menu.
        Two automatic renewals maximum; exhaustion remains visible to the operator.
        """
        clock=time.time() if now is None else now
        if not allowed_objectives:return []
        renewed=[]
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                return []
            marks=",".join("?" for _ in allowed_objectives)
            rows=conn.execute(f"""SELECT d.*,b.message AS delivered_text FROM decision_journal d
                JOIN decision_outbox b ON b.decision_id=d.decision_id AND b.stage='choices'
                JOIN objectives o ON o.objective_id=d.objective_id
                WHERE d.status='PENDING' AND b.status='SENT' AND b.telegram_message_id>0
                AND b.telegram_bot_id>0 AND b.telegram_chat_id>0 AND o.status='ACTIVE'
                AND b.next_at<=? AND d.objective_id IN ({marks})
                ORDER BY b.next_at LIMIT ?""",
                (clock-1800,*sorted(allowed_objectives),max(0,min(8,int(limit))))).fetchall()
            for row in rows:
                old=row["decision_id"];oid=row["objective_id"]
                current=live_checkpoint(oid,conn)==row["checkpoint_hash"]
                tasks=json.loads(row["affected_tasks_json"])
                awaiting=bool(tasks) and all(conn.execute(
                    "SELECT 1 FROM task_nodes WHERE objective_id=? AND task_id=? AND status='WAITING_APPROVAL'",
                    (oid,tid)).fetchone() for tid in tasks)
                can_renew=current and awaiting and row["renewal_count"]<2
                new="ren-"+uuid.uuid4().hex
                conn.execute("UPDATE decision_journal SET status=?,resolved_at=? WHERE decision_id=? AND status='PENDING'",
                    ("EXPIRED" if current else "STALE_REJECTED",clock,old))
                # Keep the original confirmed receipt intact for audit.
                if not can_renew:
                    status="EXPIRED" if current else "STALE_REJECTED"
                    if current and awaiting and row["renewal_count"]>=2:
                        status="RECOVERY_EXHAUSTED"
                        conn.execute("UPDATE decision_journal SET status=? WHERE decision_id=?",(status,old))
                    renewed.append({"old":old,"status":status})
                    continue
                conn.execute("""INSERT INTO decision_journal(decision_id,objective_id,checkpoint_hash,
                    situation,choices_json,affected_tasks_json,recommended_id,status,created_at,renewal_count,replaces_decision_id)
                    VALUES(?,?,?,?,?,?,?,'PENDING',?,?,?)""",
                    (new,oid,row["checkpoint_hash"],row["situation"],row["choices_json"],
                     row["affected_tasks_json"],row["recommended_id"],clock,row["renewal_count"]+1,old))
                message=row["delivered_text"].replace(old,new)
                if new not in message:message+="\nDecision ID: "+new
                DecisionOutbox.enqueue(conn,new,"choices","Renewed expired decision (fresh approval required).\n"+message)
                renewed.append({"old":old,"new":new,"status":"RENEWED"})
        return renewed

    def refresh_stale_context(self, *, live_checkpoint, allowed_objectives, limit=2, scope_guard=None):
        """Retire stale decision context; request fresh AI guidance without copying choices.
        Only authorized active objectives with still-waiting affected tasks qualify.
        Preserve all delivery receipts; never replay a possibly delivered message.
        """
        if not allowed_objectives:return []
        results=[]
        with closing(self._connect()) as conn, conn:
            conn.execute("BEGIN IMMEDIATE")
            if scope_guard is not None and not scope_guard():
                return []
            marks=",".join("?" for _ in allowed_objectives)
            rows=conn.execute(f"""SELECT d.* FROM decision_journal d JOIN objectives o
                ON o.objective_id=d.objective_id
                WHERE d.status IN ('WAITING_AI_SESSION','PENDING','STALE_REJECTED')
                AND o.status='ACTIVE' AND d.objective_id IN ({marks})
                AND NOT EXISTS(SELECT 1 FROM decision_journal n WHERE n.replaces_decision_id=d.decision_id)
                AND NOT EXISTS(SELECT 1 FROM decision_outbox b WHERE b.decision_id=d.decision_id
                    AND b.status IN ('SENDING','UNCERTAIN'))
                ORDER BY d.created_at""",tuple(sorted(allowed_objectives))).fetchall()
            for row in rows:
                if len(results)>=max(0,min(8,int(limit))):break
                oid=row["objective_id"];old=row["decision_id"]
                cp=live_checkpoint(oid,conn)
                if cp==row["checkpoint_hash"]:continue
                tasks=json.loads(row["affected_tasks_json"])
                if row["status"]=="WAITING_AI_SESSION":
                    packet=json.loads(row["situation"])
                    tasks=packet.get("affected_task_ids") or []
                if not isinstance(tasks,list) or not tasks:continue
                tasks=sorted(set(str(t) for t in tasks))
                if not all(conn.execute("SELECT 1 FROM task_nodes WHERE objective_id=? AND task_id=? AND status='WAITING_APPROVAL'",(oid,t)).fetchone() for t in tasks):continue
                origin=conn.execute("""SELECT value_json FROM working_memory WHERE objective_id=?
                    AND category='objective' AND mem_key='origin_conv_uuid'""",(oid,)).fetchone()
                if not origin:continue
                from uuid import UUID
                try:
                    binding=json.loads(origin[0])
                    if not isinstance(binding,str) or str(UUID(binding))!=binding:continue
                except (TypeError,ValueError):continue
                now=time.time()
                conn.execute("UPDATE decision_journal SET status='STALE_REJECTED',resolved_at=? WHERE decision_id=?",(now,old))
                conn.execute("""UPDATE decision_outbox SET status='CANCELLED',last_reason='checkpoint_changed'
                    WHERE decision_id=? AND status IN ('PENDING','RETRY')""",(old,))
                if row["renewal_count"]>=2:
                    # Persistent explicit terminal marker prevents repeated recovery scans.
                    conn.execute("UPDATE decision_journal SET status='RECOVERY_EXHAUSTED' WHERE decision_id=?",(old,))
                    results.append({"old":old,"status":"RECOVERY_EXHAUSTED"})
                    continue
                new="ctx-"+uuid.uuid4().hex
                title=conn.execute("SELECT title FROM objectives WHERE objective_id=?",(oid,)).fetchone()[0]
                fresh={"objective_id":oid,"checkpoint_hash":cp,"origin_conv_uuid":binding,
                    "objective_title":title,"issue_type":"checkpoint_changed",
                    "blocker":"Objective changed while awaiting a decision. Review current state and generate fresh choices.",
                    "affected_task_ids":tasks,"task_id":tasks[0]}
                conn.execute("""INSERT INTO decision_journal(decision_id,objective_id,checkpoint_hash,situation,
                    choices_json,affected_tasks_json,recommended_id,status,created_at,renewal_count,replaces_decision_id)
                    VALUES(?,?,?,?,?,?,'','WAITING_AI_SESSION',?,?,?)""",
                    (new,oid,cp,json.dumps(fresh),"[]",json.dumps(tasks),now,row["renewal_count"]+1,old))
                # Inform the operator once through the existing durable outbox.
                # This is a blocker notice, not a fabricated choice menu.
                DecisionOutbox.enqueue(conn,new,"waiting",
                    "ECLIPSE BRIDGE: objective changed; fresh originating-session guidance required.\n"
                    +"Decision reference: "+new)
                results.append({"old":old,"new":new,"status":"WAITING_AI_SESSION"})
        return results

    def list_pending(self, objective_id: str | None = None) -> list[dict[str, Any]]:
        with closing(self._connect()) as conn:
            if objective_id is not None:
                rows = conn.execute(
                    "SELECT * FROM decision_journal WHERE objective_id = ? AND status = 'PENDING' ORDER BY created_at ASC",
                    (objective_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM decision_journal WHERE status = 'PENDING' ORDER BY created_at ASC"
                ).fetchall()
        return [
            {
                "decision_id": r["decision_id"],
                "objective_id": r["objective_id"],
                "checkpoint_hash": r["checkpoint_hash"],
                "situation": r["situation"],
                "choices": json.loads(r["choices_json"]),
                "recommended_id": r["recommended_id"],
            }
            for r in rows
        ]
