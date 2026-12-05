"""Unified Bharat MSME AgentOS Security Architecture."""

from typing import Dict, Optional

from .admin import AdminDashboardService
from .audit import AuditLogger
from .auth import AuthService, AuthenticationError
from .crypto import KeyManager, compute_totp, mask_aadhaar, redact_secrets_and_pii
from .database import POSTGRES_RLS_DDL, SecurityDatabase
from .gateway import (
    AGENT_PERMISSION_MATRIX,
    AgentAuthorizationGateway,
    ApprovalEngine,
    ConsentManager,
    ConsentPurpose,
    DPDPComplianceManager,
    EncryptedDocumentVault,
    RiskLevel,
)
from .rbac import AccessController, AuthorizationError, Permission, ROLE_PERMISSIONS, Role


class SecurityRuntime:
    """Wires together Identity, RBAC, Multi-Tenancy, Consent, Gateway, HITL, DPDP, Audit, and Admin."""

    def __init__(self, db_path: Optional[str] = None, master_secret: Optional[str] = None):
        self.db = SecurityDatabase(db_path=db_path)
        self.km = KeyManager(master_secret=master_secret)
        self.audit = AuditLogger(self.db)
        self.access = AccessController(self.db, self.audit)
        self.auth = AuthService(self.db, self.km, self.audit)
        self.consents = ConsentManager(self.db, self.audit)
        self.approvals = ApprovalEngine(self.db, self.access, self.audit)
        self.gateway = AgentAuthorizationGateway(self.access, self.consents, self.approvals, self.audit)
        self.vault = EncryptedDocumentVault(self.db, self.km, self.gateway, self.audit)
        self.dpdp = DPDPComplianceManager(self.db, self.vault, self.consents, self.audit)
        self.admin = AdminDashboardService(self.db, self.km, self.auth, self.access, self.consents, self.dpdp, self.audit)

    def seed_demo_environment(self) -> Dict[str, str]:
        """Idempotently seeds multi-tenant MSME users, roles, and initial consents for the live platform."""
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) AS cnt FROM users")
            if cur.fetchone()["cnt"] > 0:
                return {"seeded": "already_exists"}
        finally:
            conn.close()

        # Tenants
        self.auth.create_tenant("Bharat AgentOS Platform", "SaaS Platform", "N/A", "Bengaluru", tenant_id="TEN-PLATFORM")
        self.auth.create_tenant("Kisan Agro Food Processors", "Agri-Tech & Food Processing", "14 Lakhs", "Nashik, Maharashtra", tenant_id="TEN-AGRO-001")
        self.auth.create_tenant("Kashi Silk & Handloom Weaving Unit", "Textiles & Apparel Manufacturing", "48 Lakhs", "Varanasi, Uttar Pradesh", tenant_id="TEN-TEXTILE-002")

        # Users (passwords immediately hashed via PBKDF2-HMAC-SHA256)
        admin = self.auth.register_user(
            "admin@bharatmsme.in", "Platform Super Admin", "AdminPass#2026!", Role.PLATFORM_SUPER_ADMIN.value, "TEN-PLATFORM", enable_mfa=True, auto_verify_email=True
        )
        agro_owner = self.auth.register_user(
            "sunil.patil@kisanagro.in", "Sunil Ramesh Patil", "SunilAgro#2026!", Role.MSME_BUSINESS_OWNER.value, "TEN-AGRO-001", enable_mfa=True, auto_verify_email=True
        )
        agro_emp = self.auth.register_user(
            "employee@kisanagro.in", "Ramesh Kulkarni", "EmpAgro#2026!", Role.BUSINESS_EMPLOYEE.value, "TEN-AGRO-001", enable_mfa=False, auto_verify_email=True
        )
        textile_owner = self.auth.register_user(
            "anjali.sharma@kashisilk.in", "Anjali Devi Sharma", "AnjaliSilk#2026!", Role.MSME_BUSINESS_OWNER.value, "TEN-TEXTILE-002", enable_mfa=True, auto_verify_email=True
        )
        ca = self.auth.register_user(
            "ca.mehta@taxadvisors.in", "CA Arvind Mehta", "CaMehta#2026!", Role.CA_ADVISOR.value, "TEN-PLATFORM", enable_mfa=True, auto_verify_email=True
        )
        officer = self.auth.register_user(
            "compliance@bharatmsme.in", "Neha Deshmukh (Compliance)", "CompOfficer#2026!", Role.COMPLIANCE_OFFICER.value, "TEN-PLATFORM", enable_mfa=True, auto_verify_email=True
        )
        support = self.auth.register_user(
            "support@bharatmsme.in", "Tech Support Agent", "SupportPass#2026!", Role.PLATFORM_SUPPORT.value, "TEN-PLATFORM", enable_mfa=True, auto_verify_email=True
        )
        self.auth.register_user(
            "agent-agro@bharatmsme.internal", "BharatAgentic Service (Agro)", "AgentSvcKey#2026!", Role.AI_AGENT_SERVICE.value, "TEN-AGRO-001", enable_mfa=False, auto_verify_email=True
        )
        self.auth.register_user(
            "agent-textile@bharatmsme.internal", "BharatAgentic Service (Textile)", "AgentSvcKey#2026!", Role.AI_AGENT_SERVICE.value, "TEN-TEXTILE-002", enable_mfa=False, auto_verify_email=True
        )

        # Grant initial core processing consents for Tenant 1 & Tenant 2 (leaving submission/CA sharing explicit)
        for uid, tid in [(agro_owner["user_id"], "TEN-AGRO-001"), (textile_owner["user_id"], "TEN-TEXTILE-002")]:
            for purpose in [
                ConsentPurpose.BUSINESS_PROFILE_PROCESSING,
                ConsentPurpose.DOCUMENT_EXTRACTION,
                ConsentPurpose.FINANCIAL_ANALYSIS,
                ConsentPurpose.EXTERNAL_VERIFICATION,
                ConsentPurpose.APPLICATION_PREPARATION,
            ]:
                self.consents.grant_consent(uid, tid, purpose)

        return {
            "seeded": "created",
            "admin_totp": admin["totp_secret"],
            "agro_totp": agro_owner["totp_secret"],
            "textile_totp": textile_owner["totp_secret"],
            "ca_id": ca["user_id"],
            "officer_id": officer["user_id"],
            "support_id": support["user_id"],
            "emp_id": agro_emp["user_id"],
        }


__all__ = [
    "SecurityRuntime",
    "Role",
    "Permission",
    "ROLE_PERMISSIONS",
    "AGENT_PERMISSION_MATRIX",
    "ConsentPurpose",
    "RiskLevel",
    "AuthenticationError",
    "AuthorizationError",
    "POSTGRES_RLS_DDL",
    "compute_totp",
    "mask_aadhaar",
    "redact_secrets_and_pii",
]
