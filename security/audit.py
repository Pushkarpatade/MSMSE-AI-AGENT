"""Append-only tamper-evident audit logging & suspicious security event monitoring."""

import datetime
import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional

from .crypto import redact_secrets_and_pii
from .database import SecurityDatabase


class AuditLogger:
    """Writes hash-chained, append-only audit records and triggers security alerts."""

    def __init__(self, db: SecurityDatabase):
        self.db = db

    @staticmethod
    def _utc_now() -> str:
        return datetime.datetime.now(datetime.timezone.utc).isoformat()

    def log(
        self,
        actor_id: str,
        actor_role: str,
        tenant_id: str,
        action: str,
        resource: str,
        decision: str,
        outcome: str,
        correlation_id: Optional[str] = None,
        ip_address: str = "127.0.0.1",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> str:
        corr_id = correlation_id or f"corr-{uuid.uuid4().hex[:12]}"
        ts = self._utc_now()

        # Scrub any secrets or raw Aadhaar/PAN before persisting audit metadata
        safe_meta = {}
        if metadata:
            for k, v in metadata.items():
                if any(s in k.lower() for s in ["password", "secret", "token", "otp", "pin", "raw_aadhaar", "content", "file_bytes"]):
                    safe_meta[k] = "[REDACTED]"
                else:
                    safe_meta[k] = redact_secrets_and_pii(str(v))[:200]
        meta_str = json.dumps(safe_meta, sort_keys=True)

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT record_hash FROM security_audit_logs ORDER BY id DESC LIMIT 1")
            row = cur.fetchone()
            prev_hash = row["record_hash"] if row else "GENESIS_0000000000000000"

            payload = f"{prev_hash}|{corr_id}|{actor_id}|{actor_role}|{tenant_id}|{action}|{resource}|{decision}|{outcome}|{meta_str}|{ts}"
            record_hash = hashlib.sha256(payload.encode("utf-8")).hexdigest()

            cur.execute(
                """
                INSERT INTO security_audit_logs
                (correlation_id, actor_id, actor_role, tenant_id, action, resource, decision, outcome, ip_address, metadata_json, prev_hash, record_hash, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    corr_id,
                    actor_id,
                    actor_role,
                    tenant_id,
                    action,
                    redact_secrets_and_pii(resource)[:120],
                    decision,
                    outcome,
                    ip_address,
                    meta_str,
                    prev_hash,
                    record_hash,
                    ts,
                ),
            )
            conn.commit()
        finally:
            conn.close()
        return corr_id

    def verify_chain_integrity(self) -> Dict[str, Any]:
        """Verifies the SHA-256 hash chain across all audit log rows."""
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM security_audit_logs ORDER BY id ASC")
            rows = cur.fetchall()
            expected_prev = "GENESIS_0000000000000000"
            for row in rows:
                if row["prev_hash"] != expected_prev:
                    return {"valid": False, "broken_at_id": row["id"], "total_records": len(rows)}
                payload = (
                    f"{row['prev_hash']}|{row['correlation_id']}|{row['actor_id']}|{row['actor_role']}|"
                    f"{row['tenant_id']}|{row['action']}|{row['resource']}|{row['decision']}|"
                    f"{row['outcome']}|{row['metadata_json']}|{row['timestamp']}"
                )
                recomputed = hashlib.sha256(payload.encode("utf-8")).hexdigest()
                if recomputed != row["record_hash"]:
                    return {"valid": False, "tampered_at_id": row["id"], "total_records": len(rows)}
                expected_prev = row["record_hash"]
            return {"valid": True, "total_records": len(rows)}
        finally:
            conn.close()

    def raise_alert(
        self,
        severity: str,
        alert_type: str,
        description: str,
        tenant_id: Optional[str] = None,
        user_id: Optional[str] = None,
    ) -> str:
        alert_id = f"ALT-{uuid.uuid4().hex[:10].upper()}"
        ts = self._utc_now()
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO security_alerts (alert_id, tenant_id, user_id, severity, alert_type, description, resolved, created_at)
                VALUES (?, ?, ?, ?, ?, ?, 0, ?)
                """,
                (alert_id, tenant_id, user_id, severity, alert_type, redact_secrets_and_pii(description), ts),
            )
            conn.commit()
        finally:
            conn.close()
        return alert_id

    def get_audit_logs(self, tenant_id: Optional[str] = None, limit: int = 100) -> List[Dict[str, Any]]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if tenant_id:
                cur.execute(
                    "SELECT * FROM security_audit_logs WHERE tenant_id = ? ORDER BY id DESC LIMIT ?",
                    (tenant_id, limit),
                )
            else:
                cur.execute("SELECT * FROM security_audit_logs ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def get_alerts(self, unresolved_only: bool = False) -> List[Dict[str, Any]]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if unresolved_only:
                cur.execute("SELECT * FROM security_alerts WHERE resolved = 0 ORDER BY created_at DESC")
            else:
                cur.execute("SELECT * FROM security_alerts ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def resolve_alert(self, alert_id: str) -> None:
        conn = self.db.connect()
        try:
            conn.execute("UPDATE security_alerts SET resolved = 1 WHERE alert_id = ?", (alert_id,))
            conn.commit()
        finally:
            conn.close()
