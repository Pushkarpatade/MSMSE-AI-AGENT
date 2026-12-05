"""Platform Administration service (Section K) protected by strict RBAC + MFA."""

import datetime
import uuid
from typing import Any, Dict, List

from .audit import AuditLogger
from .auth import AuthService
from .crypto import KeyManager
from .database import SecurityDatabase
from .gateway import ConsentManager, DPDPComplianceManager
from .rbac import ROLE_PERMISSIONS, AccessController, AuthorizationError, Permission, Role


class AdminDashboardService:
    """MFA-enforced Startup Platform Administration operations."""

    def __init__(
        self,
        db: SecurityDatabase,
        km: KeyManager,
        auth: AuthService,
        access: AccessController,
        consents: ConsentManager,
        dpdp: DPDPComplianceManager,
        audit: AuditLogger,
    ):
        self.db = db
        self.km = km
        self.auth = auth
        self.access = access
        self.consents = consents
        self.dpdp = dpdp
        self.audit = audit

    def _assert_admin(self, admin_actor: Dict, perm: Permission, target_tenant: str = "TEN-PLATFORM") -> None:
        if not admin_actor.get("mfa_verified", False):
            raise AuthorizationError("Admin dashboard operations require verified Multi-Factor Authentication (MFA).")
        allowed, reason = self.access.authorize_request(
            admin_actor,
            target_tenant,
            perm,
            require_mfa_for_admin=True,
        )
        if not allowed:
            raise AuthorizationError(reason)

    def list_tenants(self, admin_actor: Dict) -> List[Dict]:
        self._assert_admin(admin_actor, Permission.TENANT_MANAGE)
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM tenants ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def list_users(self, admin_actor: Dict) -> List[Dict]:
        self._assert_admin(admin_actor, Permission.USER_MANAGE)
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT user_id, email, full_name, email_verified, role, tenant_id, mfa_enabled, oauth_provider, failed_attempts, locked_until, status, created_at FROM users ORDER BY created_at DESC"
            )
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def set_account_status(self, admin_actor: Dict, target_user_id: str, new_status: str) -> bool:
        self._assert_admin(admin_actor, Permission.ACCOUNT_SUSPEND)
        if new_status not in {"active", "suspended"}:
            raise ValueError("Status must be 'active' or 'suspended'.")
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE users SET status = ? WHERE user_id = ?", (new_status, target_user_id))
            ok = cur.rowcount > 0
            if new_status == "suspended":
                conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (target_user_id,))
            conn.commit()
        finally:
            conn.close()
        self.audit.log(admin_actor["user_id"], admin_actor["role"], "TEN-PLATFORM", f"USER_STATUS_{new_status.upper()}", target_user_id, "ALLOW", "SUCCESS")
        return ok

    def suspend_tenant(self, admin_actor: Dict, tenant_id: str, suspend: bool = True) -> bool:
        self._assert_admin(admin_actor, Permission.ACCOUNT_SUSPEND, tenant_id)
        new_status = "suspended" if suspend else "active"
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE tenants SET status = ? WHERE tenant_id = ?", (new_status, tenant_id))
            ok = cur.rowcount > 0
            if suspend:
                conn.execute("UPDATE sessions SET revoked = 1 WHERE tenant_id = ?", (tenant_id,))
            conn.commit()
        finally:
            conn.close()
        self.audit.log(admin_actor["user_id"], admin_actor["role"], tenant_id, f"TENANT_{new_status.upper()}", tenant_id, "ALLOW", "SUCCESS")
        return ok

    def update_user_role(self, admin_actor: Dict, target_user_id: str, new_role: str) -> bool:
        self._assert_admin(admin_actor, Permission.ROLE_MANAGE)
        if new_role not in {r.value for r in Role}:
            raise ValueError("Invalid role.")
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE users SET role = ? WHERE user_id = ?", (new_role, target_user_id))
            ok = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()
        self.audit.log(admin_actor["user_id"], admin_actor["role"], "TEN-PLATFORM", "ROLE_UPDATED", target_user_id, "ALLOW", f"NEW_ROLE={new_role}")
        return ok

    def update_tenant_retention(self, admin_actor: Dict, tenant_id: str, retention_days: int) -> bool:
        self._assert_admin(admin_actor, Permission.RETENTION_MANAGE, tenant_id)
        if retention_days < 30 or retention_days > 3650:
            raise ValueError("Retention period must be between 30 and 3650 days.")
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE tenants SET retention_days = ? WHERE tenant_id = ?", (retention_days, tenant_id))
            ok = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()
        self.audit.log(admin_actor["user_id"], admin_actor["role"], tenant_id, "RETENTION_POLICY_UPDATED", tenant_id, "ALLOW", f"DAYS={retention_days}")
        return ok

    def grant_support_ticket(self, owner_actor: Dict, tenant_id: str, support_user_id: str, reason: str, hours: int = 4) -> str:
        allowed, msg = self.access.authorize_request(owner_actor, tenant_id, Permission.DELEGATION_MANAGE)
        if not allowed:
            raise AuthorizationError(msg)
        ticket_id = f"SUP-{uuid.uuid4().hex[:8].upper()}"
        now = datetime.datetime.now(datetime.timezone.utc)
        expires = now + datetime.timedelta(hours=hours)
        conn = self.db.connect()
        try:
            conn.execute(
                "INSERT INTO support_tickets (ticket_id, tenant_id, authorized_by_user_id, support_user_id, reason, expires_at, active, created_at) VALUES (?, ?, ?, ?, ?, ?, 1, ?)",
                (ticket_id, tenant_id, owner_actor["user_id"], support_user_id, reason, expires.isoformat(), now.isoformat()),
            )
            conn.commit()
        finally:
            conn.close()
        self.audit.log(owner_actor["user_id"], owner_actor["role"], tenant_id, "SUPPORT_TICKET_GRANTED", ticket_id, "ALLOW", "TIME_BOUND")
        return ticket_id

    def get_role_permission_matrix(self, admin_actor: Dict) -> Dict[str, List[str]]:
        self._assert_admin(admin_actor, Permission.ROLE_MANAGE)
        return {role.value: sorted([p.value for p in perms]) for role, perms in ROLE_PERMISSIONS.items()}

    def get_integration_health(self, admin_actor: Dict) -> Dict[str, Any]:
        self._assert_admin(admin_actor, Permission.PLATFORM_CONFIGURE)
        chain = self.audit.verify_chain_integrity()
        return {
            "database_sqlite": "HEALTHY",
            "postgres_rls_policy_ready": True,
            "active_encryption_key_id": self.km.active_key_id,
            "audit_hash_chain_valid": chain["valid"],
            "audit_total_records": chain["total_records"],
            "oidc_providers": ["Keycloak (OIDC PKCE)", "Google Sign-In (OIDC PKCE)"],
            "dpdp_compliance_mode": "ENFORCED",
        }
