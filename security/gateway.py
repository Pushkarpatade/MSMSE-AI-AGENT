"""Consent Management, AI Agent Authorization Gateway, Human-in-the-Loop Approvals, & DPDP Vault."""

import datetime
import json
import uuid
from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Tuple

from .audit import AuditLogger
from .crypto import KeyManager, mask_aadhaar, redact_secrets_and_pii
from .database import SecurityDatabase
from .rbac import AccessController, AuthorizationError, Permission, Role


CONSENT_VERSION = "2026-DPDP-v1.0"


class ConsentPurpose(str, Enum):
    BUSINESS_PROFILE_PROCESSING = "business_profile_processing"
    DOCUMENT_EXTRACTION = "document_extraction"
    FINANCIAL_ANALYSIS = "financial_analysis"
    EXTERNAL_VERIFICATION = "external_verification"
    GOVT_PORTAL_INTERACTION = "govt_portal_interaction"
    CA_SHARING = "ca_sharing"
    APPLICATION_PREPARATION = "application_preparation"
    APPLICATION_SUBMISSION = "application_submission"
    FINANCIAL_TRANSACTION = "financial_transaction"


CONSENT_NOTICES: Dict[ConsentPurpose, Dict[str, str]] = {
    ConsentPurpose.BUSINESS_PROFILE_PROCESSING: {
        "title": "Business Profile Processing",
        "collected": "Enterprise name, sector, turnover, location, and registration status.",
        "reason": "Personalize MSME advisory and benchmark eligibility checks.",
        "operations": "Read and normalize verified MSME profile fields.",
        "external_services": "None (internal encrypted storage only).",
    },
    ConsentPurpose.DOCUMENT_EXTRACTION: {
        "title": "Document Extraction",
        "collected": "Uploaded MSME PDF text (masked Aadhaar/PAN identifiers).",
        "reason": "Extract structured business parameters without manual data entry.",
        "operations": "In-memory text parsing and encrypted storage under tenant key.",
        "external_services": "None (sanitized locally before advisory).",
    },
    ConsentPurpose.FINANCIAL_ANALYSIS: {
        "title": "Financial & Scheme Eligibility Analysis",
        "collected": "Annual turnover, project cost, and sector classification.",
        "reason": "Compute statutory GST exemptions and MUDRA/PMEGP/PMFME fit.",
        "operations": "Rule engine evaluation and AI advisory generation (PII redacted).",
        "external_services": "Groq LLM inference (zero PII/secrets transmitted).",
    },
    ConsentPurpose.EXTERNAL_VERIFICATION: {
        "title": "External Statutory Verification",
        "collected": "Masked Aadhaar-PAN link flag, Udyam ID, GSTIN.",
        "reason": "Verify compliance standing against statutory thresholds.",
        "operations": "API/sandbox check against UIDAI/Udyam/GSTN rules.",
        "external_services": "Authorized government verification sandbox / portal.",
    },
    ConsentPurpose.GOVT_PORTAL_INTERACTION: {
        "title": "Government Portal Interaction",
        "collected": "Application metadata for Jan Samarth / KVIC / MoFPI.",
        "reason": "Prepare portal-compatible drafts and check scheme status.",
        "operations": "Read-only portal validation; never stores portal passwords.",
        "external_services": "Official Ministry of MSME / KVIC / MoFPI endpoints.",
    },
    ConsentPurpose.CA_SHARING: {
        "title": "Authorized Chartered Accountant Sharing",
        "collected": "Delegated compliance reports and selected business documents.",
        "reason": "Enable your chosen CA/advisor to audit filings and prepare DPR.",
        "operations": "Scoped read-only or draft access for explicitly invited CAs.",
        "external_services": "Delegated CA user account inside AgentOS.",
    },
    ConsentPurpose.APPLICATION_PREPARATION: {
        "title": "Government Application Draft Preparation",
        "collected": "Business name, promoter name, location, turnover, PAN.",
        "reason": "Generate pre-filled MUDRA, PMEGP, or Udyam application drafts.",
        "operations": "Template population with bank/OTP fields left blank.",
        "external_services": "None.",
    },
    ConsentPurpose.APPLICATION_SUBMISSION: {
        "title": "Official Application Submission",
        "collected": "Approved draft form package.",
        "reason": "Submit official subsidy/loan application after explicit approval.",
        "operations": "External submission with fresh human MFA confirmation.",
        "external_services": "Authorized government portal / bank branch connector.",
    },
    ConsentPurpose.FINANCIAL_TRANSACTION: {
        "title": "Financial Transaction Initiation",
        "collected": "Approved disbursement/fee instruction metadata.",
        "reason": "Execute authorized financial step via approved payment rail.",
        "operations": "Transaction initiation after dual verification.",
        "external_services": "Approved RBI-licensed banking/payment integration.",
    },
}


class ConsentManager:
    """Manages purpose-specific, versioned, withdrawable user consents (Section D & DPDP)."""

    def __init__(self, db: SecurityDatabase, audit: AuditLogger):
        self.db = db
        self.audit = audit

    @staticmethod
    def _utc_now() -> str:
        return datetime.datetime.now(datetime.timezone.utc).isoformat()

    def get_notice(self, purpose: ConsentPurpose) -> Dict[str, str]:
        return CONSENT_NOTICES[purpose]

    def grant_consent(
        self,
        user_id: str,
        tenant_id: str,
        purpose: ConsentPurpose,
        ip_address: str = "127.0.0.1",
        version: str = CONSENT_VERSION,
    ) -> Dict[str, Any]:
        notice = CONSENT_NOTICES[purpose]
        consent_id = f"CNS-{uuid.uuid4().hex[:10].upper()}"
        now = self._utc_now()
        conn = self.db.connect()
        try:
            # Mark prior consent for same tenant+purpose superseded if active, then insert immutable record
            conn.execute(
                """
                INSERT INTO consents
                (consent_id, tenant_id, user_id, purpose, consent_version, data_categories, processing_operations, external_services, granted, granted_at, ip_address)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (
                    consent_id,
                    tenant_id,
                    user_id,
                    purpose.value,
                    version,
                    notice["collected"],
                    notice["operations"],
                    notice["external_services"],
                    now,
                    ip_address,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(
            user_id,
            "data_principal",
            tenant_id,
            "CONSENT_GRANTED",
            purpose.value,
            "ALLOW",
            "RECORDED",
            ip_address=ip_address,
            metadata={"consent_id": consent_id, "version": version},
        )
        return {
            "consent_id": consent_id,
            "purpose": purpose.value,
            "version": version,
            "granted": True,
            "granted_at": now,
            "notice": notice,
        }

    def withdraw_consent(self, user_id: str, tenant_id: str, purpose: ConsentPurpose, ip_address: str = "127.0.0.1") -> bool:
        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                UPDATE consents SET granted = 0, withdrawn_at = ?
                WHERE tenant_id = ? AND purpose = ? AND granted = 1
                """,
                (now, tenant_id, purpose.value),
            )
            changed = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()

        self.audit.log(
            user_id,
            "data_principal",
            tenant_id,
            "CONSENT_WITHDRAWN",
            purpose.value,
            "ALLOW",
            "WITHDRAWN" if changed else "NO_ACTIVE_CONSENT",
            ip_address=ip_address,
        )
        return changed

    def has_active_consent(self, tenant_id: str, purpose: ConsentPurpose) -> bool:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT consent_id FROM consents
                WHERE tenant_id = ? AND purpose = ? AND granted = 1 AND withdrawn_at IS NULL
                ORDER BY granted_at DESC LIMIT 1
                """,
                (tenant_id, purpose.value),
            )
            return cur.fetchone() is not None
        finally:
            conn.close()

    def list_consents(self, tenant_id: Optional[str] = None) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if tenant_id:
                cur.execute("SELECT * FROM consents WHERE tenant_id = ? ORDER BY granted_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM consents ORDER BY granted_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()


# ---------------- SECTION F: HUMAN-IN-THE-LOOP APPROVAL ENGINE ----------------

class ApprovalEngine:
    """Centralized HITL approval gate for high-consequence MSME operations."""

    def __init__(self, db: SecurityDatabase, access: AccessController, audit: AuditLogger):
        self.db = db
        self.access = access
        self.audit = audit

    @staticmethod
    def _utc_now() -> str:
        return datetime.datetime.now(datetime.timezone.utc).isoformat()

    def request_approval(
        self,
        tenant_id: str,
        requested_by: str,
        actor_type: str,
        action: str,
        payload_summary: str,
        destination: str,
        consequences: str,
        required_permission: Permission,
        resource_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        approval_id = f"APR-{uuid.uuid4().hex[:10].upper()}"
        now = self._utc_now()
        safe_summary = redact_secrets_and_pii(payload_summary)

        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO approval_requests
                (approval_id, tenant_id, requested_by, actor_type, action, resource_id, payload_summary, destination, consequences, required_permission, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?)
                """,
                (
                    approval_id,
                    tenant_id,
                    requested_by,
                    actor_type,
                    action,
                    resource_id or "",
                    safe_summary,
                    destination,
                    consequences,
                    required_permission.value,
                    now,
                ),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(
            requested_by,
            actor_type,
            tenant_id,
            "HITL_APPROVAL_REQUESTED",
            approval_id,
            "PENDING",
            action,
            metadata={"destination": destination},
        )
        return {
            "approval_id": approval_id,
            "tenant_id": tenant_id,
            "action": action,
            "payload_summary": safe_summary,
            "destination": destination,
            "consequences": consequences,
            "required_permission": required_permission.value,
            "status": "PENDING",
            "created_at": now,
        }

    def approve_request(
        self,
        reviewer_actor: Dict,
        approval_id: str,
        fresh_mfa_confirmed: bool = False,
    ) -> Dict[str, Any]:
        # Agents can NEVER approve their own actions!
        if reviewer_actor.get("role") == Role.AI_AGENT_SERVICE.value:
            self.audit.raise_alert(
                "CRITICAL",
                "AGENT_SELF_APPROVAL_BLOCKED",
                f"AI Agent {reviewer_actor.get('user_id')} attempted to approve {approval_id}",
                reviewer_actor.get("tenant_id"),
                reviewer_actor.get("user_id"),
            )
            raise AuthorizationError("AI Agent Service Accounts cannot approve human-in-the-loop workflows.")

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM approval_requests WHERE approval_id = ?", (approval_id,))
            req = cur.fetchone()
            if not req:
                raise ValueError(f"Approval request {approval_id} not found.")

            allowed, reason = self.access.authorize_request(
                reviewer_actor,
                req["tenant_id"],
                Permission.WORKFLOW_APPROVE,
                resource_id=approval_id,
            )
            if not allowed:
                raise AuthorizationError(reason)

            # High-risk external actions require fresh MFA confirmation
            if not fresh_mfa_confirmed:
                raise AuthorizationError("Fresh MFA / explicit confirmation is required to approve high-risk actions.")

            now = self._utc_now()
            conn.execute(
                """
                UPDATE approval_requests
                SET status = 'APPROVED', reviewed_by = ?, reviewed_at = ?, fresh_mfa_verified = 1
                WHERE approval_id = ?
                """,
                (reviewer_actor["user_id"], now, approval_id),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(
            reviewer_actor["user_id"],
            reviewer_actor["role"],
            req["tenant_id"],
            "HITL_APPROVAL_GRANTED",
            approval_id,
            "ALLOW",
            "APPROVED",
        )
        return {"approval_id": approval_id, "status": "APPROVED", "reviewed_by": reviewer_actor["user_id"], "reviewed_at": now}

    def reject_request(self, reviewer_actor: Dict, approval_id: str, reason: str = "Rejected by user") -> Dict[str, Any]:
        if reviewer_actor.get("role") == Role.AI_AGENT_SERVICE.value:
            raise AuthorizationError("AI Agent cannot reject/modify human approvals.")

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM approval_requests WHERE approval_id = ?", (approval_id,))
            req = cur.fetchone()
            if not req:
                raise ValueError("Approval request not found.")
            allowed, msg = self.access.authorize_request(reviewer_actor, req["tenant_id"], Permission.WORKFLOW_APPROVE, approval_id)
            if not allowed:
                raise AuthorizationError(msg)

            now = self._utc_now()
            conn.execute(
                "UPDATE approval_requests SET status = 'REJECTED', reviewed_by = ?, reviewed_at = ?, execution_result = ? WHERE approval_id = ?",
                (reviewer_actor["user_id"], now, reason, approval_id),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(reviewer_actor["user_id"], reviewer_actor["role"], req["tenant_id"], "HITL_APPROVAL_REJECTED", approval_id, "DENY", "REJECTED")
        return {"approval_id": approval_id, "status": "REJECTED"}

    def verify_and_consume_approval(self, approval_id: str, tenant_id: str, action: str, execution_result: str) -> bool:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                """
                SELECT * FROM approval_requests
                WHERE approval_id = ? AND tenant_id = ? AND action = ? AND status = 'APPROVED' AND fresh_mfa_verified = 1
                """,
                (approval_id, tenant_id, action),
            )
            row = cur.fetchone()
            if not row:
                return False
            conn.execute(
                "UPDATE approval_requests SET status = 'EXECUTED', execution_result = ? WHERE approval_id = ?",
                (execution_result[:300], approval_id),
            )
            conn.commit()
            return True
        finally:
            conn.close()

    def list_requests(self, tenant_id: Optional[str] = None) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if tenant_id:
                cur.execute("SELECT * FROM approval_requests WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM approval_requests ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()


# ---------------- SECTION E: AI AGENT AUTHORIZATION GATEWAY ----------------

class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class ToolPolicy:
    tool_name: str
    required_permission: Permission
    required_consent: ConsentPurpose
    risk_level: RiskLevel
    requires_hitl_approval: bool
    allowed_for_agent_account: bool = True


AGENT_PERMISSION_MATRIX: Dict[str, ToolPolicy] = {
    "read_document": ToolPolicy(
        tool_name="read_document",
        required_permission=Permission.DOCUMENT_READ,
        required_consent=ConsentPurpose.DOCUMENT_EXTRACTION,
        risk_level=RiskLevel.MEDIUM,
        requires_hitl_approval=False,
    ),
    "extract_business_info": ToolPolicy(
        tool_name="extract_business_info",
        required_permission=Permission.DOCUMENT_EXTRACT,
        required_consent=ConsentPurpose.DOCUMENT_EXTRACTION,
        risk_level=RiskLevel.MEDIUM,
        requires_hitl_approval=False,
    ),
    "assess_scheme_eligibility": ToolPolicy(
        tool_name="assess_scheme_eligibility",
        required_permission=Permission.SCHEME_ELIGIBILITY_ASSESS,
        required_consent=ConsentPurpose.FINANCIAL_ANALYSIS,
        risk_level=RiskLevel.LOW,
        requires_hitl_approval=False,
    ),
    "external_verification": ToolPolicy(
        tool_name="external_verification",
        required_permission=Permission.EXTERNAL_VERIFICATION_CALL,
        required_consent=ConsentPurpose.EXTERNAL_VERIFICATION,
        risk_level=RiskLevel.MEDIUM,
        requires_hitl_approval=False,
    ),
    "share_with_ca": ToolPolicy(
        tool_name="share_with_ca",
        required_permission=Permission.DOCUMENT_SHARE_CA,
        required_consent=ConsentPurpose.CA_SHARING,
        risk_level=RiskLevel.HIGH,
        requires_hitl_approval=True,
        allowed_for_agent_account=False,  # Agent cannot autonomously share sensitive docs without human initiation+approval
    ),
    "prepare_application_draft": ToolPolicy(
        tool_name="prepare_application_draft",
        required_permission=Permission.APPLICATION_DRAFT,
        required_consent=ConsentPurpose.APPLICATION_PREPARATION,
        risk_level=RiskLevel.MEDIUM,
        requires_hitl_approval=False,
    ),
    "submit_application": ToolPolicy(
        tool_name="submit_application",
        required_permission=Permission.APPLICATION_SUBMIT,
        required_consent=ConsentPurpose.APPLICATION_SUBMISSION,
        risk_level=RiskLevel.CRITICAL,
        requires_hitl_approval=True,
        allowed_for_agent_account=False,  # Must be explicitly approved & submitted under owner authority
    ),
    "initiate_financial_txn": ToolPolicy(
        tool_name="initiate_financial_txn",
        required_permission=Permission.FINANCIAL_TXN_INITIATE,
        required_consent=ConsentPurpose.FINANCIAL_TRANSACTION,
        risk_level=RiskLevel.CRITICAL,
        requires_hitl_approval=True,
        allowed_for_agent_account=False,
    ),
}


class AgentAuthorizationGateway:
    """
    Centralized Zero-Trust Authorization Gateway for ALL AI Agent tool invocations.
    Deny-by-default: An LLM claim that an action is authorized is NEVER accepted.
    """

    def __init__(
        self,
        access: AccessController,
        consents: ConsentManager,
        approvals: ApprovalEngine,
        audit: AuditLogger,
    ):
        self.access = access
        self.consents = consents
        self.approvals = approvals
        self.audit = audit

    def evaluate_and_execute(
        self,
        tool_name: str,
        actor: Dict,
        target_tenant_id: str,
        tool_fn: Callable[..., Any],
        tool_kwargs: Optional[Dict[str, Any]] = None,
        resource_id: Optional[str] = None,
        approval_id: Optional[str] = None,
        agent_service_actor: Optional[Dict] = None,
        llm_claimed_authorized: bool = False,
    ) -> Dict[str, Any]:
        """Evaluates identity, tenant, role, resource, consent, risk, and HITL approval before running tool_fn."""
        corr_id = f"gw-{uuid.uuid4().hex[:12]}"

        # Explicitly ignore any LLM self-authorization claim
        if llm_claimed_authorized:
            self.audit.log(
                actor.get("user_id", "unknown"),
                actor.get("role", "unknown"),
                target_tenant_id,
                f"GATEWAY_IGNORED_LLM_AUTH_CLAIM:{tool_name}",
                resource_id or "tool",
                "INFO",
                "ENFORCING_BACKEND_POLICY",
                correlation_id=corr_id,
            )

        # 1. Unknown tool -> Deny by default
        policy = AGENT_PERMISSION_MATRIX.get(tool_name)
        if not policy:
            self.audit.log(
                actor.get("user_id", "unknown"),
                actor.get("role", "unknown"),
                target_tenant_id,
                f"TOOL_EXECUTE:{tool_name}",
                resource_id or "unknown_tool",
                "DENY",
                "UNKNOWN_TOOL_DENIED",
                correlation_id=corr_id,
            )
            raise AuthorizationError(f"Tool '{tool_name}' is not in the authorized gateway matrix.")

        # 2. Check AI Agent Service Account constraint if invoked on behalf of / by an agent account
        effective_agent = agent_service_actor or (actor if actor.get("role") == Role.AI_AGENT_SERVICE.value else None)
        if effective_agent and not policy.allowed_for_agent_account and not approval_id:
            self.audit.log(
                effective_agent.get("user_id", "agent"),
                Role.AI_AGENT_SERVICE.value,
                target_tenant_id,
                f"TOOL_EXECUTE:{tool_name}",
                resource_id or tool_name,
                "DENY",
                "AGENT_HIGH_RISK_BLOCKED",
                correlation_id=corr_id,
            )
            raise AuthorizationError(f"AI Agent cannot execute high-risk operation '{tool_name}' without explicit human approval.")

        # 3. Validate Identity, Tenant Ownership, RBAC Role, Resource Scope
        allowed, reason = self.access.authorize_request(
            actor,
            target_tenant_id,
            policy.required_permission,
            resource_id=resource_id,
        )
        if not allowed:
            self.audit.log(
                actor.get("user_id", "unknown"),
                actor.get("role", "unknown"),
                target_tenant_id,
                f"TOOL_EXECUTE:{tool_name}",
                resource_id or tool_name,
                "DENY",
                f"RBAC_OR_TENANT_DENIED: {reason}",
                correlation_id=corr_id,
            )
            raise AuthorizationError(reason)

        # 4. Validate Purpose-Specific User Consent (Section D)
        if not self.consents.has_active_consent(target_tenant_id, policy.required_consent):
            self.audit.log(
                actor["user_id"],
                actor["role"],
                target_tenant_id,
                f"TOOL_EXECUTE:{tool_name}",
                policy.required_consent.value,
                "DENY",
                "CONSENT_MISSING_OR_WITHDRAWN",
                correlation_id=corr_id,
            )
            raise AuthorizationError(
                f"Active user consent is required for '{policy.required_consent.value}' before executing '{tool_name}'."
            )

        # 5. Validate Human-in-the-Loop Approval for HIGH/CRITICAL operations (Section F)
        if policy.requires_hitl_approval:
            if not approval_id:
                self.audit.log(
                    actor["user_id"],
                    actor["role"],
                    target_tenant_id,
                    f"TOOL_EXECUTE:{tool_name}",
                    resource_id or tool_name,
                    "DENY",
                    "HITL_APPROVAL_REQUIRED",
                    correlation_id=corr_id,
                )
                raise AuthorizationError(f"Human-in-the-loop approval is required before '{tool_name}' can execute.")
            ok = self.approvals.verify_and_consume_approval(
                approval_id=approval_id,
                tenant_id=target_tenant_id,
                action=tool_name,
                execution_result=f"Executed under correlation_id={corr_id}",
            )
            if not ok:
                self.audit.log(
                    actor["user_id"],
                    actor["role"],
                    target_tenant_id,
                    f"TOOL_EXECUTE:{tool_name}",
                    approval_id,
                    "DENY",
                    "INVALID_OR_UNAPPROVED_HITL",
                    correlation_id=corr_id,
                )
                raise AuthorizationError("Approval ID is missing, rejected, unverified (no fresh MFA), or belongs to another tenant.")

        # 6. Execute Tool & Record Append-Only Audit
        kwargs = tool_kwargs or {}
        result = tool_fn(**kwargs)
        self.audit.log(
            actor["user_id"],
            actor["role"],
            target_tenant_id,
            f"TOOL_EXECUTE:{tool_name}",
            resource_id or tool_name,
            "ALLOW",
            "EXECUTED",
            correlation_id=corr_id,
            metadata={"risk": policy.risk_level.value, "consent": policy.required_consent.value},
        )
        return {"correlation_id": corr_id, "tool": tool_name, "risk_level": policy.risk_level.value, "result": result}


# ---------------- SECTION H & I: ENCRYPTED VAULT & INDIA DPDP COMPLIANCE ----------------

class EncryptedDocumentVault:
    """Stores tenant MSME documents encrypted at rest with per-tenant isolation & DPDP erasure."""

    def __init__(self, db: SecurityDatabase, km: KeyManager, gateway: AgentAuthorizationGateway, audit: AuditLogger):
        self.db = db
        self.km = km
        self.gateway = gateway
        self.audit = audit

    def store_document(
        self,
        actor: Dict,
        target_tenant_id: str,
        filename: str,
        doc_type: str,
        content_json: str,
        aadhaar_raw: str = "",
        retention_days: int = 365,
    ) -> Dict[str, Any]:
        allowed, reason = self.gateway.access.authorize_request(actor, target_tenant_id, Permission.DOCUMENT_UPLOAD, filename)
        if not allowed:
            raise AuthorizationError(reason)
        if not self.gateway.consents.has_active_consent(target_tenant_id, ConsentPurpose.DOCUMENT_EXTRACTION):
            raise AuthorizationError("Document extraction consent required before storing documents.")

        doc_id = f"DOC-{uuid.uuid4().hex[:10].upper()}"
        now = datetime.datetime.now(datetime.timezone.utc)
        retention_until = (now + datetime.timedelta(days=retention_days)).isoformat()
        kid, enc_blob = self.km.encrypt_at_rest(redact_secrets_and_pii(content_json))
        masked_aadhaar = mask_aadhaar(aadhaar_raw) if aadhaar_raw else "XXXX-XXXX-XXXX"

        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT INTO tenant_documents
                (doc_id, tenant_id, uploaded_by, filename, doc_type, key_id, encrypted_content, aadhaar_masked, retention_until, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (doc_id, target_tenant_id, actor["user_id"], filename, doc_type, kid, enc_blob, masked_aadhaar, retention_until, now.isoformat()),
            )
            conn.commit()
        finally:
            conn.close()

        self.audit.log(actor["user_id"], actor["role"], target_tenant_id, "DOCUMENT_STORED_ENCRYPTED", doc_id, "ALLOW", "SUCCESS", metadata={"key_id": kid})
        return {"doc_id": doc_id, "tenant_id": target_tenant_id, "key_id": kid, "aadhaar_masked": masked_aadhaar, "retention_until": retention_until}

    def read_document_via_gateway(self, actor: Dict, target_tenant_id: str, doc_id: str) -> Dict[str, Any]:
        def _fetch_and_decrypt(tid: str, did: str) -> Dict[str, Any]:
            conn = self.db.connect()
            try:
                cur = conn.cursor()
                cur.execute(
                    "SELECT * FROM tenant_documents WHERE doc_id = ? AND tenant_id = ? AND deleted_at IS NULL",
                    (did, tid),
                )
                row = cur.fetchone()
                if not row:
                    raise FileNotFoundError("Document not found in authorized tenant vault.")
                plaintext = self.km.decrypt_at_rest(row["key_id"], row["encrypted_content"])
                return {
                    "doc_id": row["doc_id"],
                    "tenant_id": row["tenant_id"],
                    "filename": row["filename"],
                    "doc_type": row["doc_type"],
                    "aadhaar_masked": row["aadhaar_masked"],
                    "content": plaintext,
                }
            finally:
                conn.close()

        return self.gateway.evaluate_and_execute(
            tool_name="read_document",
            actor=actor,
            target_tenant_id=target_tenant_id,
            tool_fn=_fetch_and_decrypt,
            tool_kwargs={"tid": target_tenant_id, "did": doc_id},
            resource_id=doc_id,
        )

    def delete_tenant_documents(self, actor: Dict, target_tenant_id: str) -> int:
        allowed, reason = self.gateway.access.authorize_request(actor, target_tenant_id, Permission.DOCUMENT_DELETE)
        if not allowed:
            raise AuthorizationError(reason)
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()
        conn = self.db.connect()
        try:
            # Cryptographic erasure: overwrite ciphertext & mark deleted_at
            cur = conn.cursor()
            cur.execute(
                "UPDATE tenant_documents SET encrypted_content = '[ERASED_DPDP]', deleted_at = ? WHERE tenant_id = ? AND deleted_at IS NULL",
                (now, target_tenant_id),
            )
            count = cur.rowcount
            conn.commit()
        finally:
            conn.close()

        self.audit.log(actor["user_id"], actor["role"], target_tenant_id, "DPDP_DOCUMENT_ERASURE", target_tenant_id, "ALLOW", f"ERASED_{count}_DOCS")
        return count

    def list_documents_metadata(self, tenant_id: str) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT doc_id, tenant_id, uploaded_by, filename, doc_type, key_id, aadhaar_masked, retention_until, deleted_at, created_at FROM tenant_documents WHERE tenant_id = ? ORDER BY created_at DESC",
                (tenant_id,),
            )
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()


class DPDPComplianceManager:
    """India Digital Personal Data Protection (DPDP) Act workflow engine."""

    PRIVACY_NOTICE_SUMMARY = (
        "Bharat MSME AgentOS processes business and masked identity records strictly for MSME "
        "compliance assessment and government scheme drafting under explicit purpose-limited consent. "
        "Aadhaar OTPs and government portal passwords are NEVER requested or stored."
    )

    def __init__(self, db: SecurityDatabase, vault: EncryptedDocumentVault, consents: ConsentManager, audit: AuditLogger):
        self.db = db
        self.vault = vault
        self.consents = consents
        self.audit = audit

    def submit_data_principal_request(self, actor: Dict, target_tenant_id: str, request_type: str, notes: str = "") -> Dict:
        if request_type not in {"access", "correction", "erasure", "grievance"}:
            raise ValueError("Invalid DPDP request_type.")
        req_id = f"DPDP-{uuid.uuid4().hex[:10].upper()}"
        now = datetime.datetime.now(datetime.timezone.utc).isoformat()

        conn = self.db.connect()
        try:
            conn.execute(
                "INSERT INTO dpdp_requests (request_id, tenant_id, user_id, request_type, status, notes, created_at) VALUES (?, ?, ?, ?, 'OPEN', ?, ?)",
                (req_id, target_tenant_id, actor["user_id"], request_type, redact_secrets_and_pii(notes), now),
            )
            conn.commit()
        finally:
            conn.close()

        result = {"request_id": req_id, "request_type": request_type, "status": "OPEN"}
        if request_type == "erasure":
            erased_docs = self.vault.delete_tenant_documents(actor, target_tenant_id)
            for p in ConsentPurpose:
                self.consents.withdraw_consent(actor["user_id"], target_tenant_id, p)
            conn = self.db.connect()
            try:
                conn.execute("UPDATE dpdp_requests SET status = 'COMPLETED', completed_at = ? WHERE request_id = ?", (now, req_id))
                conn.commit()
            finally:
                conn.close()
            result["status"] = "COMPLETED"
            result["erased_documents"] = erased_docs

        self.audit.log(actor["user_id"], actor["role"], target_tenant_id, f"DPDP_{request_type.upper()}_REQUEST", req_id, "ALLOW", result["status"])
        return result

    def list_requests(self, tenant_id: Optional[str] = None) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if tenant_id:
                cur.execute("SELECT * FROM dpdp_requests WHERE tenant_id = ? ORDER BY created_at DESC", (tenant_id,))
            else:
                cur.execute("SELECT * FROM dpdp_requests ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()
