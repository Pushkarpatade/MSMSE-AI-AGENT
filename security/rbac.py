"""Role-Based Access Control (RBAC), Multi-Tenant Authorization, and Delegated Access."""

import datetime
import json
import uuid
from enum import Enum
from typing import Dict, List, Optional, Set, Tuple

from .audit import AuditLogger
from .database import SecurityDatabase


class Role(str, Enum):
    PLATFORM_SUPER_ADMIN = "platform_super_admin"
    MSME_BUSINESS_OWNER = "msme_business_owner"
    BUSINESS_EMPLOYEE = "business_employee"
    CA_ADVISOR = "ca_advisor"
    COMPLIANCE_OFFICER = "compliance_officer"
    PLATFORM_SUPPORT = "platform_support"
    AI_AGENT_SERVICE = "ai_agent_service"


class Permission(str, Enum):
    # Platform & Admin
    PLATFORM_CONFIGURE = "platform:configure"
    TENANT_MANAGE = "tenant:manage"
    USER_MANAGE = "user:manage"
    ROLE_MANAGE = "role:manage"
    AUDIT_VIEW_ALL = "audit:view_all"
    SECURITY_ALERT_MANAGE = "security:alert_manage"
    ACCOUNT_SUSPEND = "account:suspend"
    RETENTION_MANAGE = "retention:manage"

    # Business & Document Operations
    BUSINESS_PROFILE_READ = "business_profile:read"
    BUSINESS_PROFILE_UPDATE = "business_profile:update"
    DOCUMENT_UPLOAD = "document:upload"
    DOCUMENT_READ = "document:read"
    DOCUMENT_EXTRACT = "document:extract"
    DOCUMENT_DELETE = "document:delete"
    DOCUMENT_SHARE_CA = "document:share_ca"

    # Advisory & Compliance
    SCHEME_ELIGIBILITY_ASSESS = "scheme:assess"
    EXTERNAL_VERIFICATION_CALL = "external:verify"
    COMPLIANCE_REVIEW = "compliance:review"
    COMPLIANCE_VALIDATE = "compliance:validate"
    COMPLIANCE_ESCALATE = "compliance:escalate"

    # Workflows & Approvals
    APPLICATION_DRAFT = "application:draft"
    APPLICATION_SUBMIT = "application:submit"
    FINANCIAL_TXN_INITIATE = "financial:initiate"
    WORKFLOW_APPROVE = "workflow:approve"

    # Delegation & Access
    EMPLOYEE_ACCESS_MANAGE = "employee:manage"
    DELEGATION_MANAGE = "delegation:manage"
    CONSENT_MANAGE = "consent:manage"

    # Support (Restricted)
    SUPPORT_TICKET_VIEW = "support:ticket_view"


# Deny-by-default Role -> Permission matrix
ROLE_PERMISSIONS: Dict[Role, Set[Permission]] = {
    Role.PLATFORM_SUPER_ADMIN: {
        Permission.PLATFORM_CONFIGURE,
        Permission.TENANT_MANAGE,
        Permission.USER_MANAGE,
        Permission.ROLE_MANAGE,
        Permission.AUDIT_VIEW_ALL,
        Permission.SECURITY_ALERT_MANAGE,
        Permission.ACCOUNT_SUSPEND,
        Permission.RETENTION_MANAGE,
        Permission.SUPPORT_TICKET_VIEW,
        # Note: Super Admin does NOT automatically hold unrestricted tenant document share/submit rights without audit
    },
    Role.MSME_BUSINESS_OWNER: {
        Permission.BUSINESS_PROFILE_READ,
        Permission.BUSINESS_PROFILE_UPDATE,
        Permission.DOCUMENT_UPLOAD,
        Permission.DOCUMENT_READ,
        Permission.DOCUMENT_EXTRACT,
        Permission.DOCUMENT_DELETE,
        Permission.DOCUMENT_SHARE_CA,
        Permission.SCHEME_ELIGIBILITY_ASSESS,
        Permission.EXTERNAL_VERIFICATION_CALL,
        Permission.COMPLIANCE_REVIEW,
        Permission.APPLICATION_DRAFT,
        Permission.APPLICATION_SUBMIT,
        Permission.FINANCIAL_TXN_INITIATE,
        Permission.WORKFLOW_APPROVE,
        Permission.EMPLOYEE_ACCESS_MANAGE,
        Permission.DELEGATION_MANAGE,
        Permission.CONSENT_MANAGE,
    },
    Role.BUSINESS_EMPLOYEE: {
        Permission.BUSINESS_PROFILE_READ,
        Permission.DOCUMENT_UPLOAD,
        Permission.DOCUMENT_READ,
        Permission.DOCUMENT_EXTRACT,
        Permission.SCHEME_ELIGIBILITY_ASSESS,
        Permission.APPLICATION_DRAFT,
        # Explicitly cannot approve financial/legal workflows, delete data, or submit govt applications
    },
    Role.CA_ADVISOR: {
        Permission.BUSINESS_PROFILE_READ,
        Permission.DOCUMENT_READ,
        Permission.COMPLIANCE_REVIEW,
        Permission.SCHEME_ELIGIBILITY_ASSESS,
        Permission.APPLICATION_DRAFT,
        # Only works on explicitly delegated tenant resources & within granted delegation permissions
    },
    Role.COMPLIANCE_OFFICER: {
        Permission.BUSINESS_PROFILE_READ,
        Permission.DOCUMENT_READ,
        Permission.COMPLIANCE_REVIEW,
        Permission.COMPLIANCE_VALIDATE,
        Permission.COMPLIANCE_ESCALATE,
    },
    Role.PLATFORM_SUPPORT: {
        Permission.SUPPORT_TICKET_VIEW,
        # No unrestricted access to customer documents; exceptional access requires active support_ticket
    },
    Role.AI_AGENT_SERVICE: {
        Permission.BUSINESS_PROFILE_READ,
        Permission.DOCUMENT_READ,
        Permission.DOCUMENT_EXTRACT,
        Permission.SCHEME_ELIGIBILITY_ASSESS,
        Permission.EXTERNAL_VERIFICATION_CALL,
        Permission.APPLICATION_DRAFT,
        # Explicitly CANNOT self-grant permissions, approve workflows, manage roles, or submit unapproved govt applications
    },
}


class AuthorizationError(PermissionError):
    """Raised whenever an authorization or tenant isolation check fails."""


class AccessController:
    """Enforces RBAC, strict Multi-Tenant Isolation, and Delegated Access."""

    def __init__(self, db: SecurityDatabase, audit: AuditLogger):
        self.db = db
        self.audit = audit

    @staticmethod
    def _utc_now() -> datetime.datetime:
        return datetime.datetime.now(datetime.timezone.utc)

    def role_has_permission(self, role_str: str, perm: Permission) -> bool:
        try:
            role = Role(role_str)
        except ValueError:
            return False
        return perm in ROLE_PERMISSIONS.get(role, set())

    def _get_active_delegation(
        self,
        conn,
        delegate_user_id: str,
        target_tenant_id: str,
        required_perm: Permission,
        resource_id: Optional[str] = None,
    ) -> Optional[dict]:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT * FROM delegations
            WHERE tenant_id = ? AND delegate_user_id = ? AND status = 'active'
            """,
            (target_tenant_id, delegate_user_id),
        )
        now = self._utc_now()
        for row in cur.fetchall():
            starts = datetime.datetime.fromisoformat(row["starts_at"])
            expires = datetime.datetime.fromisoformat(row["expires_at"])
            if not (starts <= now <= expires):
                continue
            perms = json.loads(row["permissions_json"])
            if required_perm.value not in perms:
                continue
            scope = row["resource_scope"]
            if scope != "*" and resource_id and resource_id not in scope.split(","):
                continue
            return dict(row)
        return None

    def _has_support_ticket(self, conn, support_user_id: str, target_tenant_id: str) -> bool:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT * FROM support_tickets
            WHERE tenant_id = ? AND support_user_id = ? AND active = 1
            """,
            (target_tenant_id, support_user_id),
        )
        now = self._utc_now()
        for row in cur.fetchall():
            if datetime.datetime.fromisoformat(row["expires_at"]) >= now:
                return True
        return False

    def authorize_request(
        self,
        actor: Dict,
        target_tenant_id: str,
        required_perm: Permission,
        resource_id: Optional[str] = None,
        require_mfa_for_admin: bool = True,
    ) -> Tuple[bool, str]:
        """
        Deny-by-default authorization check combining:
        1. Actor validity & role RBAC
        2. Server-validated tenant ownership (never trusts unverified frontend tenant_id)
        3. Delegated access (for CAs / external advisors)
        4. Audited break-glass ticket (for Platform Support)
        5. Tenant active status
        """
        if not actor or not actor.get("user_id") or not actor.get("role"):
            return False, "Unauthenticated actor denied (deny-by-default)."

        actor_id = actor["user_id"]
        role_str = actor["role"]
        actor_tenant = actor.get("tenant_id")

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            # Authoritative server-side lookup of user status, role, and tenant ownership (never trust unverified client claims)
            cur.execute("SELECT status, role, tenant_id FROM users WHERE user_id = ?", (actor_id,))
            u_row = cur.fetchone()
            if not u_row or u_row["status"] != "active":
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "tenant", "DENY", "INACTIVE_ACCOUNT")
                return False, "User account is suspended or inactive."
            role_str = u_row["role"]
            actor_tenant = u_row["tenant_id"]

            # Prevent AI Agent Service Account from ever holding admin/approval/role-change permissions
            if role_str == Role.AI_AGENT_SERVICE.value and required_perm in {
                Permission.ROLE_MANAGE,
                Permission.USER_MANAGE,
                Permission.TENANT_MANAGE,
                Permission.PLATFORM_CONFIGURE,
                Permission.WORKFLOW_APPROVE,
                Permission.DELEGATION_MANAGE,
            }:
                self.audit.raise_alert("HIGH", "AGENT_PRIVILEGE_ESCALATION", f"AI agent attempted forbidden permission {required_perm.value}", target_tenant_id, actor_id)
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "rbac", "DENY", "AGENT_PRIVILEGE_VIOLATION")
                return False, f"AI Agent Service Account is strictly prohibited from {required_perm.value}."

            cur.execute("SELECT status FROM tenants WHERE tenant_id = ?", (target_tenant_id,))
            t_row = cur.fetchone()
            if not t_row:
                return False, "Target tenant does not exist."
            if t_row["status"] != "active" and role_str != Role.PLATFORM_SUPER_ADMIN.value:
                return False, "Tenant account is suspended."

            # Platform Super Admin checks
            if role_str == Role.PLATFORM_SUPER_ADMIN.value:
                if require_mfa_for_admin and not actor.get("mfa_verified", False):
                    self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "admin", "DENY", "ADMIN_MFA_REQUIRED")
                    return False, "Platform Super Admin operations require verified MFA."
                if self.role_has_permission(role_str, required_perm):
                    self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "platform", "ALLOW", "ADMIN_AUTHORIZED")
                    return True, "Authorized (Platform Super Admin with MFA)."
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "tenant_data", "DENY", "ADMIN_SCOPE_DENIED")
                return False, f"Role {role_str} lacks permission {required_perm.value}."

            # Platform Support exceptional ticket check
            if role_str == Role.PLATFORM_SUPPORT.value:
                if required_perm == Permission.SUPPORT_TICKET_VIEW and self._has_support_ticket(conn, actor_id, target_tenant_id):
                    self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "support_case", "ALLOW", "SUPPORT_TICKET_AUTHORIZED")
                    return True, "Authorized via time-bound support ticket."
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "customer_doc", "DENY", "SUPPORT_NO_TICKET")
                return False, "Platform Support has no unrestricted access to customer documents."

            # Compliance Officer assigned-case check
            if role_str == Role.COMPLIANCE_OFFICER.value:
                if not self.role_has_permission(role_str, required_perm):
                    return False, f"Role {role_str} lacks permission {required_perm.value}."
                if actor_tenant == target_tenant_id or self._get_active_delegation(conn, actor_id, target_tenant_id, required_perm, resource_id):
                    self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "case", "ALLOW", "COMPLIANCE_CASE_AUTHORIZED")
                    return True, "Authorized for assigned compliance case."
                self.audit.raise_alert("MEDIUM", "CROSS_TENANT_ACCESS_ATTEMPT", f"Compliance officer {actor_id} attempted unassigned tenant {target_tenant_id}", target_tenant_id, actor_id)
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "case", "DENY", "UNASSIGNED_TENANT")
                return False, "Compliance Officer may access only assigned cases."

            # Cross-tenant check for Owners, Employees, CAs, AI Service Accounts
            if actor_tenant != target_tenant_id:
                # Only external delegated professionals (CA / Advisor) can cross tenant boundaries, and ONLY with an active delegation!
                if role_str == Role.CA_ADVISOR.value:
                    delegation = self._get_active_delegation(conn, actor_id, target_tenant_id, required_perm, resource_id)
                    if delegation and self.role_has_permission(role_str, required_perm):
                        self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "delegated_resource", "ALLOW", "DELEGATED_CA_ACCESS")
                        return True, f"Authorized via active delegation {delegation['delegation_id']}."
                self.audit.raise_alert(
                    "HIGH",
                    "CROSS_TENANT_ACCESS_VIOLATION",
                    f"Actor {actor_id} (tenant={actor_tenant}) attempted {required_perm.value} on tenant {target_tenant_id}",
                    target_tenant_id,
                    actor_id,
                )
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "tenant", "DENY", "CROSS_TENANT_BLOCKED")
                return False, "Cross-tenant access denied: resource belongs to another MSME tenant."

            # Same-tenant checks
            if not self.role_has_permission(role_str, required_perm):
                self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "resource", "DENY", "RBAC_PERMISSION_DENIED")
                return False, f"Permission denied: role '{role_str}' cannot perform '{required_perm.value}'."

            # Business Employee explicit resource check if restricted resource_id is scoped
            if role_str == Role.BUSINESS_EMPLOYEE.value:
                delegation = self._get_active_delegation(conn, actor_id, target_tenant_id, required_perm, resource_id)
                # If employee has explicit delegation record, enforce its scope; otherwise deny sensitive doc deletion/sharing
                if resource_id and delegation is None and required_perm in {Permission.DOCUMENT_READ, Permission.APPLICATION_DRAFT}:
                    # Check if any explicit delegation exists for this employee
                    cur.execute("SELECT COUNT(*) AS cnt FROM delegations WHERE tenant_id = ? AND delegate_user_id = ?", (target_tenant_id, actor_id))
                    if cur.fetchone()["cnt"] > 0:
                        self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id, "DENY", "EMPLOYEE_SCOPE_DENIED")
                        return False, "Business Employee does not have explicit access to this resource."

            # For same-tenant CA Advisor, still require explicit delegation unless none exists? No—ALWAYS require explicit delegation!
            if role_str == Role.CA_ADVISOR.value:
                delegation = self._get_active_delegation(conn, actor_id, target_tenant_id, required_perm, resource_id)
                if not delegation:
                    self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "resource", "DENY", "CA_DELEGATION_REQUIRED")
                    return False, "CA / Advisor requires an active, non-expired delegation from the business owner."

            self.audit.log(actor_id, role_str, target_tenant_id, required_perm.value, resource_id or "tenant", "ALLOW", "RBAC_AUTHORIZED")
            return True, "Authorized."
        finally:
            conn.close()

    # ---------------- SECTION G: DELEGATED ACCESS MANAGEMENT ----------------

    def invite_delegate(
        self,
        owner_actor: Dict,
        target_tenant_id: str,
        delegate_email: str,
        delegate_role: str,
        permissions: List[str],
        resource_scope: str = "*",
        valid_days: int = 30,
        delegate_user_id: Optional[str] = None,
    ) -> Dict:
        allowed, reason = self.authorize_request(owner_actor, target_tenant_id, Permission.DELEGATION_MANAGE)
        if not allowed:
            raise AuthorizationError(reason)

        if delegate_role not in {Role.CA_ADVISOR.value, Role.BUSINESS_EMPLOYEE.value, Role.COMPLIANCE_OFFICER.value}:
            raise ValueError("Delegated access can only be granted to CA/Advisor, Compliance Officer, or Business Employee.")

        # Validate requested permissions against delegate role's allowed ceiling (prevent privilege escalation!)
        valid_role_perms = {p.value for p in ROLE_PERMISSIONS[Role(delegate_role)]}
        invalid_perms = [p for p in permissions if p not in valid_role_perms]
        if invalid_perms:
            raise AuthorizationError(f"Cannot delegate permissions outside {delegate_role} role ceiling: {invalid_perms}")

        now = self._utc_now()
        expires = now + datetime.timedelta(days=valid_days)
        delegation_id = f"DEL-{uuid.uuid4().hex[:10].upper()}"

        conn = self.db.connect()
        try:
            if not delegate_user_id:
                cur = conn.cursor()
                cur.execute("SELECT user_id FROM users WHERE email = ?", (delegate_email.lower().strip(),))
                row = cur.fetchone()
                if row:
                    delegate_user_id = row["user_id"]

            conn.execute(
                """
                INSERT INTO delegations
                (delegation_id, tenant_id, granted_by_user_id, delegate_user_id, delegate_email, delegate_role, permissions_json, resource_scope, status, starts_at, expires_at, created_at, notification_sent)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, 1)
                """,
                (
                    delegation_id,
                    target_tenant_id,
                    owner_actor["user_id"],
                    delegate_user_id,
                    delegate_email.lower().strip(),
                    delegate_role,
                    json.dumps(permissions),
                    resource_scope,
                    now.isoformat(),
                    expires.isoformat(),
                    now.isoformat(),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(
            owner_actor["user_id"],
            owner_actor["role"],
            target_tenant_id,
            "DELEGATION_GRANTED",
            delegation_id,
            "ALLOW",
            "SUCCESS",
            metadata={"delegate_email": delegate_email, "role": delegate_role, "expires_at": expires.isoformat()},
        )
        return {
            "delegation_id": delegation_id,
            "tenant_id": target_tenant_id,
            "delegate_email": delegate_email,
            "delegate_role": delegate_role,
            "permissions": permissions,
            "resource_scope": resource_scope,
            "expires_at": expires.isoformat(),
            "status": "active",
            "notification_dispatched": True,
        }

    def update_delegation_permissions(
        self,
        owner_actor: Dict,
        target_tenant_id: str,
        delegation_id: str,
        new_permissions: List[str],
        new_scope: Optional[str] = None,
    ) -> bool:
        allowed, reason = self.authorize_request(owner_actor, target_tenant_id, Permission.DELEGATION_MANAGE)
        if not allowed:
            raise AuthorizationError(reason)

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT delegate_role FROM delegations WHERE delegation_id = ? AND tenant_id = ?", (delegation_id, target_tenant_id))
            row = cur.fetchone()
            if not row:
                return False
            role_ceiling = {p.value for p in ROLE_PERMISSIONS[Role(row["delegate_role"])]}
            if any(p not in role_ceiling for p in new_permissions):
                raise AuthorizationError("Requested permissions exceed delegate role ceiling.")

            if new_scope is not None:
                conn.execute(
                    "UPDATE delegations SET permissions_json = ?, resource_scope = ? WHERE delegation_id = ? AND tenant_id = ?",
                    (json.dumps(new_permissions), new_scope, delegation_id, target_tenant_id),
                )
            else:
                conn.execute(
                    "UPDATE delegations SET permissions_json = ? WHERE delegation_id = ? AND tenant_id = ?",
                    (json.dumps(new_permissions), delegation_id, target_tenant_id),
                )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(owner_actor["user_id"], owner_actor["role"], target_tenant_id, "DELEGATION_UPDATED", delegation_id, "ALLOW", "SUCCESS")
        return True

    def revoke_delegation(self, owner_actor: Dict, target_tenant_id: str, delegation_id: str) -> bool:
        allowed, reason = self.authorize_request(owner_actor, target_tenant_id, Permission.DELEGATION_MANAGE)
        if not allowed:
            raise AuthorizationError(reason)

        now = self._utc_now().isoformat()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "UPDATE delegations SET status = 'revoked', revoked_at = ? WHERE delegation_id = ? AND tenant_id = ?",
                (now, delegation_id, target_tenant_id),
            )
            changed = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()

        if changed:
            self.audit.log(owner_actor["user_id"], owner_actor["role"], target_tenant_id, "DELEGATION_REVOKED", delegation_id, "ALLOW", "IMMEDIATE_REVOCATION")
        return changed

    def list_delegations(self, tenant_id: Optional[str] = None) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if tenant_id:
                cur.execute("SELECT * FROM delegations WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM delegations ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()
