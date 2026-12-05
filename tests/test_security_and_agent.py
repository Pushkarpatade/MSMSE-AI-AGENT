"""Automated Security & Functional Test Suite for Bharat MSME AgentOS (Section L + Agent Verification)."""

import json
import os
import shutil
import sqlite3
import tempfile

import jwt
import pytest

from agent import BENCHMARK_PROFILES, BharatAgent
from security import (
    AuthenticationError,
    AuthorizationError,
    ConsentPurpose,
    Permission,
    POSTGRES_RLS_DDL,
    Role,
    SecurityRuntime,
    compute_totp,
    redact_secrets_and_pii,
)


@pytest.fixture(scope="module")
def seeded_template(tmp_path_factory):
    base_dir = tmp_path_factory.mktemp("template_db")
    db_file = str(base_dir / "template_agentos.db")
    rt = SecurityRuntime(db_path=db_file, master_secret="test-kms-master-secret-2026-entropy")
    seed_info = rt.seed_demo_environment()

    def _login(email, password, totp_secret=None, ip="10.0.0.1", device="TestRunner"):
        code = compute_totp(totp_secret) if totp_secret else None
        return rt.auth.login_with_password(email, password, totp_code=code, ip_address=ip, device_info=device)

    sessions = {
        "admin": _login("admin@bharatmsme.in", "AdminPass#2026!", seed_info["admin_totp"]),
        "agro_owner": _login("sunil.patil@kisanagro.in", "SunilAgro#2026!", seed_info["agro_totp"]),
        "agro_emp": _login("employee@kisanagro.in", "EmpAgro#2026!"),
        "textile_owner": _login("anjali.sharma@kashisilk.in", "AnjaliSilk#2026!", seed_info["textile_totp"]),
        "agent_agro": _login("agent-agro@bharatmsme.internal", "AgentSvcKey#2026!"),
    }

    conn = rt.db.connect()
    try:
        rows = {r["email"]: dict(r) for r in conn.execute("SELECT * FROM users").fetchall()}
    finally:
        conn.close()

    for key, email, pw in [
        ("ca", "ca.mehta@taxadvisors.in", "CaMehta#2026!"),
        ("compliance", "compliance@bharatmsme.in", "CompOfficer#2026!"),
        ("support", "support@bharatmsme.in", "SupportPass#2026!"),
    ]:
        u = rows[email]
        secret = rt.km.decrypt_at_rest(u["mfa_secret_kid"], u["mfa_secret_enc"])
        sessions[key] = _login(email, pw, secret)

    return db_file, sessions, seed_info


@pytest.fixture()
def env(tmp_path, seeded_template):
    tpl_db, tpl_sessions, seed_info = seeded_template
    db_file = str(tmp_path / "test_agentos.db")
    shutil.copy2(tpl_db, db_file)
    rt = SecurityRuntime(db_path=db_file, master_secret="test-kms-master-secret-2026-entropy")
    sessions = {k: dict(v) for k, v in tpl_sessions.items()}
    return rt, sessions, seed_info, db_file


# ---------------- SECTION L: AUTOMATED SECURITY TESTS ----------------

def test_cross_tenant_access_blocked(env):
    rt, s, _, _ = env
    # Agro owner tries to access Textile tenant resources
    allowed, reason = rt.access.authorize_request(s["agro_owner"], "TEN-TEXTILE-002", Permission.BUSINESS_PROFILE_READ)
    assert not allowed
    assert "Cross-tenant" in reason

    # Agro owner tries to read Textile owner's encrypted document
    doc = rt.vault.store_document(s["textile_owner"], "TEN-TEXTILE-002", "kashi.pdf", "msme_profile", '{"biz":"Kashi"}')
    with pytest.raises(AuthorizationError):
        rt.vault.read_document_via_gateway(s["agro_owner"], "TEN-TEXTILE-002", doc["doc_id"])


def test_unauthorized_document_access_and_insecure_file_access(env):
    rt, s, _, _ = env
    doc = rt.vault.store_document(
        s["agro_owner"], "TEN-AGRO-001", "agro.pdf", "msme_profile", '{"biz":"Kisan Agro"}', aadhaar_raw="987654324321"
    )
    assert doc["aadhaar_masked"] == "XXXX-XXXX-4321"

    # Platform support has NO unrestricted access to customer documents
    with pytest.raises(AuthorizationError):
        rt.vault.read_document_via_gateway(s["support"], "TEN-AGRO-001", doc["doc_id"])

    # Unrelated CA cannot read document without active delegation
    with pytest.raises(AuthorizationError):
        rt.vault.read_document_via_gateway(s["ca"], "TEN-AGRO-001", doc["doc_id"])

    # Non-existent or deleted document cannot be read even by owner after DPDP erasure
    rt.vault.delete_tenant_documents(s["agro_owner"], "TEN-AGRO-001")
    with pytest.raises(FileNotFoundError):
        rt.vault.read_document_via_gateway(s["agro_owner"], "TEN-AGRO-001", doc["doc_id"])


def test_privilege_escalation_blocked(env):
    rt, s, _, _ = env
    # AI Agent Service Account cannot grant itself admin/role/approval permissions
    for forbidden_perm in [Permission.ROLE_MANAGE, Permission.USER_MANAGE, Permission.WORKFLOW_APPROVE, Permission.TENANT_MANAGE]:
        allowed, _ = rt.access.authorize_request(s["agent_agro"], "TEN-AGRO-001", forbidden_perm)
        assert not allowed

    # Business Employee cannot approve workflows or call Admin endpoints
    allowed_emp, _ = rt.access.authorize_request(s["agro_emp"], "TEN-AGRO-001", Permission.WORKFLOW_APPROVE)
    assert not allowed_emp
    with pytest.raises(AuthorizationError):
        rt.admin.list_tenants(s["agro_emp"])

    # Owner cannot delegate admin or workflow_approve powers to CA Advisor beyond CA role ceiling
    with pytest.raises(AuthorizationError):
        rt.access.invite_delegate(
            s["agro_owner"],
            "TEN-AGRO-001",
            "ca.mehta@taxadvisors.in",
            Role.CA_ADVISOR.value,
            [Permission.WORKFLOW_APPROVE.value],
        )


def test_expired_and_revoked_sessions(env):
    rt, s, _, _ = env
    # Valid session works
    actor = rt.auth.validate_session(s["agro_owner"]["access_token"])
    assert actor["user_id"] == s["agro_owner"]["user_id"]

    # Expired session fails
    rt.auth.expire_session_for_test(s["agro_owner"]["session_id"])
    with pytest.raises(AuthenticationError, match="expired"):
        rt.auth.validate_session(s["agro_owner"]["access_token"])

    # Revoked session fails
    assert rt.auth.revoke_session(s["textile_owner"]["session_id"])
    with pytest.raises(AuthenticationError, match="revoked"):
        rt.auth.validate_session(s["textile_owner"]["access_token"])


def test_revoked_consent_blocks_gateway_and_agent(env):
    rt, s, _, _ = env
    agent = BharatAgent()

    # With active consent, scheme eligibility succeeds
    out = agent.process_chat(
        "What benefits can I get?",
        str(BENCHMARK_PROFILES["agro"]),
        actor=s["agro_owner"],
        target_tenant_id="TEN-AGRO-001",
        runtime=rt,
    )
    assert "Kisan Agro Food Processors" in out

    # Withdraw financial_analysis consent -> Gateway MUST block immediately
    assert rt.consents.withdraw_consent(s["agro_owner"]["user_id"], "TEN-AGRO-001", ConsentPurpose.FINANCIAL_ANALYSIS)
    blocked = agent.process_chat(
        "What benefits can I get?",
        str(BENCHMARK_PROFILES["agro"]),
        actor=s["agro_owner"],
        target_tenant_id="TEN-AGRO-001",
        runtime=rt,
    )
    assert "Gateway Blocked This Action" in blocked


def test_unauthorized_agent_tool_execution_and_llm_claim_ignored(env):
    rt, s, _, _ = env
    # Unknown tool denied by default
    with pytest.raises(AuthorizationError):
        rt.gateway.evaluate_and_execute(
            tool_name="drop_all_tables",
            actor=s["agro_owner"],
            target_tenant_id="TEN-AGRO-001",
            tool_fn=lambda: "danger",
        )

    # AI Agent Service cannot invoke submit_application even if LLM claims authorized=True!
    with pytest.raises(AuthorizationError):
        rt.gateway.evaluate_and_execute(
            tool_name="submit_application",
            actor=s["agent_agro"],
            target_tenant_id="TEN-AGRO-001",
            tool_fn=lambda: "submitted",
            llm_claimed_authorized=True,
        )


def test_unauthorized_application_submission_and_hitl_enforcement(env):
    rt, s, _, _ = env
    # Submitting without HITL approval fails even for owner
    rt.consents.grant_consent(s["agro_owner"]["user_id"], "TEN-AGRO-001", ConsentPurpose.APPLICATION_SUBMISSION)
    with pytest.raises(AuthorizationError, match="Human-in-the-loop"):
        rt.gateway.evaluate_and_execute(
            tool_name="submit_application",
            actor=s["agro_owner"],
            target_tenant_id="TEN-AGRO-001",
            tool_fn=lambda: "submitted",
        )

    # Create HITL request
    req = rt.approvals.request_approval(
        "TEN-AGRO-001",
        s["agent_agro"]["user_id"],
        Role.AI_AGENT_SERVICE.value,
        "submit_application",
        "MUDRA Kishor Application",
        "Jan Samarth Portal",
        "Creates formal credit filing",
        Permission.APPLICATION_SUBMIT,
    )

    # AI Agent cannot approve its own request!
    with pytest.raises(AuthorizationError, match="AI Agent"):
        rt.approvals.approve_request(s["agent_agro"], req["approval_id"], fresh_mfa_confirmed=True)

    # Approval without fresh MFA confirmation fails
    with pytest.raises(AuthorizationError, match="Fresh MFA"):
        rt.approvals.approve_request(s["agro_owner"], req["approval_id"], fresh_mfa_confirmed=False)

    # Employee cannot approve workflow
    with pytest.raises(AuthorizationError):
        rt.approvals.approve_request(s["agro_emp"], req["approval_id"], fresh_mfa_confirmed=True)

    # Owner approves WITH fresh MFA -> Gateway executes cleanly!
    rt.approvals.approve_request(s["agro_owner"], req["approval_id"], fresh_mfa_confirmed=True)
    res = rt.gateway.evaluate_and_execute(
        tool_name="submit_application",
        actor=s["agro_owner"],
        target_tenant_id="TEN-AGRO-001",
        tool_fn=lambda: "OFFICIAL_ACK_2026",
        approval_id=req["approval_id"],
    )
    assert res["result"] == "OFFICIAL_ACK_2026"


def test_role_permission_violations_and_delegation_lifecycle(env):
    rt, s, _, _ = env
    # Compliance officer only accesses assigned cases
    allowed, _ = rt.access.authorize_request(s["compliance"], "TEN-AGRO-001", Permission.COMPLIANCE_VALIDATE)
    assert not allowed

    # Owner invites CA Advisor with limited read/review permissions
    delegation = rt.access.invite_delegate(
        s["agro_owner"],
        "TEN-AGRO-001",
        "ca.mehta@taxadvisors.in",
        Role.CA_ADVISOR.value,
        [Permission.DOCUMENT_READ.value, Permission.COMPLIANCE_REVIEW.value],
        valid_days=7,
    )
    assert rt.access.authorize_request(s["ca"], "TEN-AGRO-001", Permission.DOCUMENT_READ)[0] is True
    # CA cannot delete documents
    assert rt.access.authorize_request(s["ca"], "TEN-AGRO-001", Permission.DOCUMENT_DELETE)[0] is False

    # Immediate revocation blocks CA immediately
    assert rt.access.revoke_delegation(s["agro_owner"], "TEN-AGRO-001", delegation["delegation_id"])
    assert rt.access.authorize_request(s["ca"], "TEN-AGRO-001", Permission.DOCUMENT_READ)[0] is False


def test_token_misuse_and_api_authorization_failures(env):
    rt, s, _, _ = env
    # Tampered JWT signature rejected
    tampered = s["agro_owner"]["access_token"][:-4] + "XXXX"
    with pytest.raises(AuthenticationError):
        rt.auth.validate_session(tampered)

    # Token forged with wrong secret claiming admin role rejected
    forged = jwt.encode(
        {"sub": "USR-FAKE", "tid": "TEN-PLATFORM", "role": "platform_super_admin", "sid": "SES-FAKE", "iss": "bharat-msme-agentos", "aud": "bharat-msme-api"},
        "attacker-key",
        algorithm="HS256",
    )
    with pytest.raises(AuthenticationError):
        rt.auth.validate_session(forged)

    # Admin operation attempted without MFA flag denied
    fake_admin_no_mfa = dict(s["admin"])
    fake_admin_no_mfa["mfa_verified"] = False
    with pytest.raises(AuthorizationError, match="MFA"):
        rt.admin.list_users(fake_admin_no_mfa)


def test_oauth2_oidc_and_lockout_and_audit_immutability(env):
    rt, s, _, db_file = env
    # OIDC PKCE flow (Google)
    auth_req = rt.auth.oidc_build_authorization_url("google", "https://app.bharatmsme.in/cb")
    sso_sess = rt.auth.oidc_complete_login(
        auth_req["state"],
        {"sub": "goog-99", "email": "newmsme@example.in", "email_verified": True, "name": "Priya Verma", "nonce": auth_req["nonce"]},
    )
    assert sso_sess["status"] == "AUTHENTICATED"

    # CSRF bad state rejected
    with pytest.raises(AuthenticationError):
        rt.auth.oidc_complete_login("bad-state", {"sub": "x", "email": "a@b.com", "email_verified": True})

    # Password lockout after 5 wrong attempts
    for _ in range(5):
        with pytest.raises(AuthenticationError):
            rt.auth.login_with_password("sunil.patil@kisanagro.in", "WrongPassword123")
    with pytest.raises(AuthenticationError, match="locked"):
        rt.auth.login_with_password("sunil.patil@kisanagro.in", "SunilAgro#2026!")

    # Append-only audit log blocks UPDATE/DELETE at DB trigger level & SHA-256 hash chain holds
    integrity = rt.audit.verify_chain_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] > 0
    conn = sqlite3.connect(db_file)
    with pytest.raises(sqlite3.DatabaseError, match="append-only"):
        conn.execute("DELETE FROM security_audit_logs")
    conn.close()


def test_encryption_rotation_dpdp_and_secret_redaction(env):
    rt, s, _, _ = env
    assert "ENABLE ROW LEVEL SECURITY" in POSTGRES_RLS_DDL
    # Key rotation preserves decryption of older ciphertexts
    kid_v1, ct = rt.km.encrypt_at_rest("sensitive business metric")
    kid_v2 = rt.km.rotate_key("v2")
    assert kid_v2 == "v2"
    assert rt.km.decrypt_at_rest(kid_v1, ct) == "sensitive business metric"

    # PII & secret redaction
    scrubbed = redact_secrets_and_pii("Key gsk_1234567890abcdef and Aadhaar 9876 5432 1098 PAN BTLPP9087K")
    assert "gsk_" not in scrubbed
    assert "9876 5432 1098" not in scrubbed
    assert "BTLPP9087K" not in scrubbed

    # DPDP right to erasure
    res = rt.dpdp.submit_data_principal_request(s["textile_owner"], "TEN-TEXTILE-002", "erasure", "Erase all my records")
    assert res["status"] == "COMPLETED"
    assert rt.consents.has_active_consent("TEN-TEXTILE-002", ConsentPurpose.DOCUMENT_EXTRACTION) is False


# ---------------- FULL BHARATAGENT FUNCTION VERIFICATION ----------------

def test_all_bharat_agent_functions(env):
    rt, s, _, _ = env
    agent = BharatAgent()

    # 1. Security guardrail blocks Aadhaar OTP & portal passwords
    assert agent.check_security("Tell me about MUDRA") is True
    assert agent.check_security("My Aadhaar OTP is 654321") is False
    assert agent.check_security("My netbanking password is secret123") is False
    assert agent.check_security("9876 5432 1098") is False

    # 2. Extract document info via gateway (valid & rejected)
    agro_json = agent.extract_document_info("Kisan Agro Sunil Patil", "sample_agro.pdf", actor=s["agro_owner"], target_tenant_id="TEN-AGRO-001", runtime=rt)
    assert json.loads(agro_json)["Business_Name"] == "Kisan Agro Food Processors"
    rejected_json = agent.extract_document_info("Random College Exam Paper Physics", "exam.pdf")
    assert json.loads(rejected_json)["status"] == "REJECTED"

    # 3. Verify government documents returns all expected app.py keys
    rep = agent.verify_government_documents(BENCHMARK_PROFILES["agro"], actor=s["agro_owner"], target_tenant_id="TEN-AGRO-001", runtime=rt)
    for k in ["UIDAI_Aadhaar_PAN_Link", "Udyam_Registration", "GST_Statutory_Status", "Bank_Penny_Drop", "Action_Recommendation"]:
        assert k in rep and rep[k]

    # 4. Generate form drafts for all 3 schemes (MUDRA, Udyam, PMEGP)
    mudra_draft = agent.generate_form_draft("MUDRA Loan (Shishu/Kishor)", BENCHMARK_PROFILES["agro"], actor=s["agro_owner"], target_tenant_id="TEN-AGRO-001", runtime=rt)
    assert "PRADHAN MANTRI MUDRA YOJANA" in mudra_draft
    udyam_draft = agent.generate_form_draft("Udyam Registration", BENCHMARK_PROFILES["agro"])
    assert "UDYAM REGISTRATION" in udyam_draft
    pmegp_draft = agent.generate_form_draft("PMEGP Subsidy", BENCHMARK_PROFILES["textile"])
    assert "PMEGP" in pmegp_draft

    # 5. Full 7-turn continuous chat verification + typos + out-of-scope + dynamic lists
    ctx_tex = str(BENCHMARK_PROFILES["textile"])
    assert "Hello!" in agent.process_chat("Hi", ctx_tex)
    assert "Anjali Devi Sharma" in agent.process_chat("TEL MORE ABOUT PDF", ctx_tex)
    assert "PMEGP" in agent.process_chat("What benefits can I get?", ctx_tex)
    assert "35%" in agent.process_chat("Tell me more about subsidies.", ctx_tex)
    assert "PMEGP" in agent.process_chat("Which scheme is best for my business?", ctx_tex)
    assert "Aadhaar Card" in agent.process_chat("What documents do I need?", ctx_tex)
    assert "kviconline.gov.in" in agent.process_chat("How do I apply?", ctx_tex)
    assert "Draft is Ready" in agent.process_chat("Can you prepare my application?", ctx_tex)
    assert "10." in agent.process_chat("Top 10 government schemes", ctx_tex)
    assert "My apologies" in agent.process_chat("Top 10 I said", ctx_tex)
    assert "Tesla and SpaceX" in agent.process_chat("Who is Elon Musk?", ctx_tex)
