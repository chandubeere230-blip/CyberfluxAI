"""SQLite append-only audit log with SHA-256 hash chaining for tamper evidence."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cyberflux.schemas import AuditEntry


class AuditLogger:
    """Persistent tamper-evident audit logger for CyberFluxAI decisions & actions."""

    def __init__(self, db_path: str | Path = "data/audit_log.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.db_path))

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_entries (
                    seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    incident_id TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    action_id TEXT,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    @staticmethod
    def _compute_hash(
        timestamp: str,
        incident_id: str,
        actor: str,
        event_type: str,
        action_id: Optional[str],
        details_json: str,
        prev_hash: str,
    ) -> str:
        payload = f"{timestamp}|{incident_id}|{actor}|{event_type}|{action_id or ''}|{details_json}|{prev_hash}"
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def log(
        self,
        incident_id: str,
        actor: str,
        event_type: str,
        details: Dict[str, Any],
        action_id: Optional[str] = None,
    ) -> AuditEntry:
        ts = datetime.now(timezone.utc).isoformat()
        details_json = json.dumps(details, sort_keys=True, default=str)

        with self._connect() as conn:
            row = conn.execute(
                "SELECT entry_hash FROM audit_entries ORDER BY seq_id DESC LIMIT 1"
            ).fetchone()
            prev_hash = row[0] if row else "GENESIS"
            entry_hash = self._compute_hash(
                ts, incident_id, actor, event_type, action_id, details_json, prev_hash
            )
            cur = conn.execute(
                """
                INSERT INTO audit_entries (
                    timestamp, incident_id, actor, event_type, action_id, details_json, prev_hash, entry_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (ts, incident_id, actor, event_type, action_id, details_json, prev_hash, entry_hash),
            )
            conn.commit()
            seq_id = int(cur.lastrowid)

        return AuditEntry(
            seq_id=seq_id,
            timestamp=datetime.fromisoformat(ts),
            incident_id=incident_id,
            actor=actor,
            event_type=event_type,
            action_id=action_id,
            details=details,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def list_entries(self, incident_id: Optional[str] = None) -> List[AuditEntry]:
        with self._connect() as conn:
            if incident_id:
                rows = conn.execute(
                    "SELECT seq_id, timestamp, incident_id, actor, event_type, action_id, details_json, prev_hash, entry_hash "
                    "FROM audit_entries WHERE incident_id = ? ORDER BY seq_id ASC",
                    (incident_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT seq_id, timestamp, incident_id, actor, event_type, action_id, details_json, prev_hash, entry_hash "
                    "FROM audit_entries ORDER BY seq_id ASC"
                ).fetchall()

        return [
            AuditEntry(
                seq_id=r[0],
                timestamp=datetime.fromisoformat(r[1]),
                incident_id=r[2],
                actor=r[3],
                event_type=r[4],
                action_id=r[5],
                details=json.loads(r[6]),
                prev_hash=r[7],
                entry_hash=r[8],
            )
            for r in rows
        ]

    def verify_chain(self) -> bool:
        entries = self.list_entries()
        expected_prev = "GENESIS"
        for e in entries:
            if e.prev_hash != expected_prev:
                return False
            details_json = json.dumps(e.details, sort_keys=True, default=str)
            recomputed = self._compute_hash(
                e.timestamp.isoformat(),
                e.incident_id,
                e.actor,
                e.event_type,
                e.action_id,
                details_json,
                e.prev_hash,
            )
            if recomputed != e.entry_hash:
                return False
            expected_prev = e.entry_hash
        return True
