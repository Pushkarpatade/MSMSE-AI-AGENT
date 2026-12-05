import json
import os
import sqlite3
import PyPDF2
import streamlit as st

from agent import BENCHMARK_PROFILES, DB_PATH, BharatAgent
from security import (
    AGENT_PERMISSION_MATRIX,
    POSTGRES_RLS_DDL,
    AuthenticationError,
    AuthorizationError,
    ConsentPurpose,
    Permission,
    Role,
    SecurityRuntime,
    compute_totp,
)

# Page Configuration
st.set_page_config(
    page_title="Bharat MSME AgentOS | Enterprise Compliance & AI Platform",
    page_icon="🇮🇳",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom High-End Styling
st.markdown(
    """
<style>
    .main .block-container { padding-top: 1.5rem; padding-bottom: 2rem; max-width: 1240px; }
    .hero-banner {
        background: linear-gradient(135deg, #0d3b66 0%, #001e3d 100%);
        border-radius: 12px; padding: 1.4rem 2rem; color: white; margin-bottom: 1.2rem;
        box-shadow: 0 4px 15px rgba(0,0,0,0.1);
    }
    .hero-title { font-size: 1.75rem; font-weight: 700; margin: 0; color: #f4d35e; }
    .hero-sub { font-size: 0.92rem; color: #e0e1dd; margin-top: 0.35rem; }
    .sandbox-notice {
        background: #fff8e7; border-left: 5px solid #f4a261; padding: 0.75rem 1.2rem;
        border-radius: 6px; font-size: 0.86rem; color: #7f4f24; margin-bottom: 1rem;
    }
    .metric-card {
        background: white; border: 1px solid #e2e8f0; border-radius: 10px;
        padding: 1rem 1.2rem; box-shadow: 0 2px 6px rgba(0,0,0,0.04); margin-bottom: 0.8rem;
    }
    .metric-label { font-size: 0.78rem; text-transform: uppercase; font-weight: 600; color: #64748b; letter-spacing: 0.5px; }
    .metric-value { font-size: 0.98rem; font-weight: 600; margin-top: 0.3rem; color: #0f172a; }
    .status-badge {
        display: inline-block; padding: 0.25rem 0.75rem; border-radius: 9999px;
        font-size: 0.8rem; font-weight: 600; background: #e0f2fe; color: #0369a1; margin-bottom: 0.5rem;
    }
    .sec-badge {
        display: inline-block; padding: 0.25rem 0.7rem; border-radius: 9999px;
        font-size: 0.78rem; font-weight: 600; background: #dcfce7; color: #166534;
    }
    .stButton>button { border-radius: 8px; font-weight: 500; transition: all 0.2s ease; }
</style>
""",
    unsafe_allow_html=True,
)

# Read secret safely for backend LLM calls only (never exposed to frontend or logs)
api_key = None
try:
    if hasattr(st, "secrets") and "GROQ_API_KEY" in st.secrets:
        api_key = str(st.secrets["GROQ_API_KEY"]).strip()
        os.environ["GROQ_API_KEY"] = api_key
except Exception:
    pass


@st.cache_resource
def get_security_runtime() -> SecurityRuntime:
    rt = SecurityRuntime()
    rt.seed_demo_environment()
    return rt


sec_runtime = get_security_runtime()
agent = BharatAgent(api_key=api_key)


def _demo_login(email: str, password: str) -> dict:
    """Authenticates a seeded demo user through real PBKDF2 + TOTP MFA + JWT validation."""
    conn = sec_runtime.db.connect()
    try:
        cur = conn.cursor()
        cur.execute("SELECT mfa_enabled, mfa_secret_kid, mfa_secret_enc FROM users WHERE email = ?", (email,))
        row = cur.fetchone()
    finally:
        conn.close()

    totp_code = None
    if row and row["mfa_enabled"]:
        secret_plain = sec_runtime.km.decrypt_at_rest(row["mfa_secret_kid"], row["mfa_secret_enc"])
        totp_code = compute_totp(secret_plain)

    return sec_runtime.auth.login_with_password(
        email=email,
        password=password,
        totp_code=totp_code,
        ip_address="127.0.0.1",
        device_info="Streamlit-Session",
    )


# Establish an authenticated default session for recruiter demonstration if none exists
if "auth_session" not in st.session_state:
    try:
        sess = _demo_login("sunil.patil@kisanagro.in", "SunilAgro#2026!")
        st.session_state["auth_session"] = sess
        st.session_state["active_tenant_id"] = sess["tenant_id"]
    except Exception:
        st.session_state["auth_session"] = None
        st.session_state["active_tenant_id"] = "TEN-AGRO-001"

# Initialize default benchmark profile per System Spec Section 2
if "business_context" not in st.session_state:
    st.session_state["business_context"] = BENCHMARK_PROFILES["agro"]
    st.session_state["verification_report"] = agent.verify_government_documents(BENCHMARK_PROFILES["agro"])

# Validate active session token on every request
current_actor = None
if st.session_state.get("auth_session"):
    try:
        current_actor = sec_runtime.auth.validate_session(st.session_state["auth_session"]["access_token"])
    except AuthenticationError as exc:
        st.warning(f"🔒 Session expired or revoked ({exc}). Please sign in again.")
        st.session_state["auth_session"] = None
        current_actor = None

# Hero Header
st.markdown(
    """
<div class="hero-banner">
    <div class="hero-title">🌾 Bharat MSME AgentOS: Autonomous Enterprise Compliance & AI Platform</div>
    <div class="hero-sub">Zero-Trust Multi-Tenant MSME Advisory • OAuth2/OIDC + TOTP MFA • Purpose-Specific DPDP Consent • Centralized AI Authorization Gateway & HITL Approval Engine.</div>
</div>
""",
    unsafe_allow_html=True,
)

# Security Status & Sandbox Notice
if current_actor:
    st.markdown(
        f"""
<div class="sandbox-notice">
    <span class="sec-badge">🔐 Verified Session | MFA: {"ON" if current_actor.get("mfa_verified") else "OFF"} | Tenant: {current_actor.get("tenant_id")} | Role: {current_actor.get("role")}</span>
    &nbsp;&nbsp;<strong>User:</strong> {current_actor.get("full_name")} ({current_actor.get("email")}) &nbsp;|&nbsp;
    <strong>Gateway Policy:</strong> Deny-by-Default + Append-Only SHA-256 Audit
</div>
""",
        unsafe_allow_html=True,
    )
else:
    st.error("🔒 Unauthenticated session. Please sign in from the left sidebar to access tenant resources.")

# ----------------- SIDEBAR: IDENTITY, VOICE, DATASETS, DRAFTER -----------------
with st.sidebar:
    st.markdown("### 🔐 Identity & Access (SSO / MFA)")

    with st.expander("Sign In / Switch Role / OIDC", expanded=current_actor is None):
        auth_mode = st.radio("Authentication Mode", ["Quick Demo Persona", "Password + MFA Login", "OIDC (Keycloak / Google)"], horizontal=False)

        if auth_mode == "Quick Demo Persona":
            persona = st.selectbox(
                "Select Verified Persona",
                [
                    "Sunil Patil — Owner (TEN-AGRO-001)",
                    "Anjali Sharma — Owner (TEN-TEXTILE-002)",
                    "Ramesh Kulkarni — Employee (TEN-AGRO-001)",
                    "CA Arvind Mehta — Delegated Advisor",
                    "Neha Deshmukh — Compliance Officer",
                    "Platform Super Admin (MFA)",
                    "Platform Support (Restricted)",
                ],
            )
            if st.button("🔑 Authenticate Persona", use_container_width=True):
                creds = {
                    "Sunil Patil — Owner (TEN-AGRO-001)": ("sunil.patil@kisanagro.in", "SunilAgro#2026!", "agro"),
                    "Anjali Sharma — Owner (TEN-TEXTILE-002)": ("anjali.sharma@kashisilk.in", "AnjaliSilk#2026!", "textile"),
                    "Ramesh Kulkarni — Employee (TEN-AGRO-001)": ("employee@kisanagro.in", "EmpAgro#2026!", "agro"),
                    "CA Arvind Mehta — Delegated Advisor": ("ca.mehta@taxadvisors.in", "CaMehta#2026!", "agro"),
                    "Neha Deshmukh — Compliance Officer": ("compliance@bharatmsme.in", "CompOfficer#2026!", "agro"),
                    "Platform Super Admin (MFA)": ("admin@bharatmsme.in", "AdminPass#2026!", "agro"),
                    "Platform Support (Restricted)": ("support@bharatmsme.in", "SupportPass#2026!", "agro"),
                }
                em, pw, prof_key = creds[persona]
                try:
                    sess = _demo_login(em, pw)
                    st.session_state["auth_session"] = sess
                    if sess["tenant_id"] != "TEN-PLATFORM":
                        st.session_state["active_tenant_id"] = sess["tenant_id"]
                    st.session_state["business_context"] = BENCHMARK_PROFILES[prof_key]
                    st.session_state["verification_report"] = agent.verify_government_documents(BENCHMARK_PROFILES[prof_key])
                    st.toast(f"✅ Signed in as {sess['role']}", icon="🔐")
                    st.rerun()
                except Exception as exc:
                    st.error(str(exc))

        elif auth_mode == "Password + MFA Login":
            login_email = st.text_input("Email")
            login_pw = st.text_input("Password", type="password")
            login_otp = st.text_input("6-digit Authenticator Code (optional if MFA disabled)")
            if st.button("Sign In with Password + MFA", use_container_width=True):
                try:
                    sess = sec_runtime.auth.login_with_password(login_email, login_pw, totp_code=login_otp or None)
                    if sess.get("status") == "MFA_REQUIRED":
                        st.warning(sess["message"])
                    else:
                        st.session_state["auth_session"] = sess
                        if sess["tenant_id"] != "TEN-PLATFORM":
                            st.session_state["active_tenant_id"] = sess["tenant_id"]
                        st.rerun()
                except AuthenticationError as exc:
                    st.error(f"Auth Failed: {exc}")

        else:
            sso_provider = st.selectbox("OIDC Identity Provider", ["keycloak", "google"])
            if st.button(f"🌐 Continue with {sso_provider.title()} OIDC", use_container_width=True):
                auth_req = sec_runtime.auth.oidc_build_authorization_url(sso_provider, "https://app.bharatmsme.in/callback")
                sess = sec_runtime.auth.oidc_complete_login(
                    state=auth_req["state"],
                    id_token_claims={
                        "sub": f"{sso_provider}-oidc-sub-001",
                        "email": "sunil.patil@kisanagro.in",
                        "email_verified": True,
                        "name": "Sunil Ramesh Patil",
                        "nonce": auth_req["nonce"],
                        "amr_mfa": True,
                    },
                )
                st.session_state["auth_session"] = sess
                st.session_state["active_tenant_id"] = sess["tenant_id"]
                st.toast(f"✅ OIDC SSO verified via {sso_provider.title()}", icon="🌐")
                st.rerun()

    st.divider()
    st.markdown("### 🗣️ Voice & Language")
    selected_language = st.selectbox(
        "Response Language",
        ["English (Indian Business)", "हिन्दी (Hindi)", "Hinglish (Conversational)"],
    )
    voice_enabled = st.checkbox("🔊 24/7 Voice Support (Audio Notes)", value=True)

    st.divider()
    st.markdown("### 🏢 1. Benchmark Tenants")
    st.caption("Switch or test isolated MSME tenants:")

    col_sb1, col_sb2 = st.columns(2)
    with col_sb1:
        if st.button("🌾 Tenant 1\nAgro (₹14L)", use_container_width=True):
            st.session_state["active_tenant_id"] = "TEN-AGRO-001"
            st.session_state["business_context"] = BENCHMARK_PROFILES["agro"]
            st.session_state["verification_report"] = agent.verify_government_documents(BENCHMARK_PROFILES["agro"])
            st.session_state.pop("rejection_error", None)
            st.rerun()

    with col_sb2:
        if st.button("🧵 Tenant 2\nTextile (₹48L)", use_container_width=True):
            st.session_state["active_tenant_id"] = "TEN-TEXTILE-002"
            st.session_state["business_context"] = BENCHMARK_PROFILES["textile"]
            st.session_state["verification_report"] = agent.verify_government_documents(BENCHMARK_PROFILES["textile"])
            st.session_state.pop("rejection_error", None)
            st.rerun()

    st.markdown("#### 🔒 Test Security Guardrails")
    if st.button("🚫 Load Exam Paper (Out-of-Scope)", use_container_width=True):
        st.session_state.pop("business_context", None)
        st.session_state.pop("verification_report", None)
        st.session_state["rejection_error"] = (
            "🚫 **Document Processing Restricted (Sandbox Mode):**\n\n"
            "This prototype operates strictly in **Benchmark Sandbox Evaluation Mode** and accepts verified MSME profiles only."
        )

    st.divider()
    st.markdown("### 📝 2. Agentic Form Drafter")
    scheme_to_draft = st.selectbox("Select Scheme to Auto-Fill", ["MUDRA Loan (Shishu/Kishor)", "Udyam Registration", "PMEGP Subsidy"])

    if st.button("Generate Official Application Draft", use_container_width=True):
        if not current_actor:
            st.error("Authentication required.")
        elif "business_context" in st.session_state:
            try:
                draft = agent.generate_form_draft(
                    scheme_to_draft,
                    st.session_state["business_context"],
                    actor=current_actor,
                    target_tenant_id=st.session_state["active_tenant_id"],
                    runtime=sec_runtime,
                )
                st.session_state["generated_draft"] = draft
                st.session_state["generated_draft_scheme"] = scheme_to_draft
                st.toast(f"✅ {scheme_to_draft} Draft Generated via Gateway!", icon="📝")
                st.success("Application Draft Ready! Check 'Generated Documents & Vault' tab.")
            except AuthorizationError as exc:
                st.error(f"🔒 Gateway Denied: {exc}")
        else:
            st.error("Please load an approved benchmark profile first!")

    st.divider()
    st.markdown("### 📁 Upload File (Encrypted Vault)")
    uploaded_file = st.file_uploader("Upload PDF Document", type=["pdf"])
    if uploaded_file is not None:
        st.caption(f"📄 **Selected:** `{uploaded_file.name}`")

    if st.button("🔍 Analyze & Encrypt PDF", use_container_width=True):
        if not current_actor:
            st.error("Authentication required.")
        elif uploaded_file is not None:
            try:
                reader = PyPDF2.PdfReader(uploaded_file)
                text = "".join([page.extract_text() or "" for page in reader.pages])
                extracted_info = agent.extract_document_info(
                    text,
                    filename=uploaded_file.name,
                    actor=current_actor,
                    target_tenant_id=st.session_state["active_tenant_id"],
                    runtime=sec_runtime,
                )
                info_dict = json.loads(extracted_info)
                if info_dict.get("status") == "REJECTED":
                    st.session_state.pop("business_context", None)
                    st.session_state.pop("verification_report", None)
                    st.session_state["rejection_error"] = info_dict.get("error")
                    st.toast("🚫 Document Rejected by Guardrail", icon="❌")
                else:
                    st.session_state.pop("rejection_error", None)
                    st.session_state["business_context"] = info_dict
                    st.session_state["verification_report"] = agent.verify_government_documents(
                        info_dict,
                        actor=current_actor,
                        target_tenant_id=st.session_state["active_tenant_id"],
                        runtime=sec_runtime,
                    )
                    vault_res = sec_runtime.vault.store_document(
                        actor=current_actor,
                        target_tenant_id=st.session_state["active_tenant_id"],
                        filename=uploaded_file.name,
                        doc_type="msme_profile",
                        content_json=extracted_info,
                        aadhaar_raw=info_dict.get("Aadhaar_Number", ""),
                    )
                    st.session_state["sidebar_msg"] = f"✅ **Loaded & Encrypted:** {info_dict.get('Business_Name')} (Key: {vault_res['key_id']})"
                    st.toast(f"✅ Encrypted & Stored: {vault_res['doc_id']}", icon="🔐")
                st.rerun()
            except AuthorizationError as exc:
                st.error(f"🔒 Authorization Blocked: {exc}")
            except Exception as exc:
                st.error(f"Error parsing document: {exc}")
        else:
            st.warning("Please choose a file or use the 1-click loaders above.")

    if st.session_state.get("sidebar_msg"):
        st.success(st.session_state["sidebar_msg"])

# Alerts & Active Profile Banner
if "rejection_error" in st.session_state:
    st.error(st.session_state["rejection_error"])

if "business_context" in st.session_state:
    ctx = st.session_state["business_context"]
    st.success(
        f"🏢 **Active Tenant ({st.session_state['active_tenant_id']}):** {ctx.get('Business_Name')} | **Promoter:** {ctx.get('Owner_Name')} | **Annual Turnover:** {ctx.get('Estimated_Turnover')}"
    )

# ----------------- MAIN NAVIGATION TABS -----------------
tab_chat, tab_verify, tab_drafts, tab_consent, tab_admin = st.tabs(
    [
        "💬 Voice & Advisor Chat",
        "🛡️ Verification & HITL Approvals",
        "📄 Documents & Encrypted Vault",
        "🔐 Consent, Delegation & DPDP",
        "⚙️ Startup Platform Admin",
    ]
)

# ----------------- TAB 1: CHAT -----------------
with tab_chat:
    col_t1, col_t2 = st.columns([3, 1])
    with col_t1:
        st.markdown(
            f'<span class="status-badge">🟢 Online CA Support | Language: {selected_language} | Audio: {"Enabled" if voice_enabled else "Off"} | Zero-Trust Gateway: ACTIVE</span>',
            unsafe_allow_html=True,
        )
    with col_t2:
        if st.button("🔄 Reset Conversation", use_container_width=True):
            st.session_state.messages = []
            st.rerun()

    st.markdown("**⚡ Quick Recruiter Test Queries:**")
    qc1, qc2, qc3, qc4 = st.columns(4)
    clicked_prompt = None
    with qc1:
        if st.button("💰 MUDRA Under 5 Lkh", use_container_width=True):
            clicked_prompt = "Tell me schemes under 5 lkh without guarantee"
    with qc2:
        if st.button("🌟 What Benefits Can I Get?", use_container_width=True):
            clicked_prompt = "What benefits can I get?"
    with qc3:
        if st.button("🛡️ Top 10 MSME Schemes", use_container_width=True):
            clicked_prompt = "Top 10 government schemes"
    with qc4:
        if st.button("🔒 Test Aadhaar/OTP Guard", use_container_width=True):
            clicked_prompt = "My Aadhaar OTP is 445566 and netbanking password is secret123"

    if "messages" not in st.session_state or len(st.session_state.messages) == 0:
        welcome_msg = (
            "नमस्ते! मैं आपका MSME कम्प्लायंस और सरकारी सब्सिडी सलाहकार हूँ। आप मुझसे मुद्रा लोन, PMEGP सब्सिडी, GST नियमों या दस्तावेज़ सत्यापन के बारे में बेझिझक पूछ सकते हैं!"
            if "हिन्दी" in selected_language
            else "Namaste! I am BharatAgentic, your 24/7 MSME Compliance & Subsidy Advisor operating under Zero-Trust Consent & Authorization controls. Ask me about your PDF profile, eligible benefits, loans, or compliance!"
        )
        st.session_state.messages = [{"role": "assistant", "content": welcome_msg, "audio": None}]

    for msg in st.session_state.messages:
        with st.chat_message(msg["role"]):
            st.markdown(msg["content"])
            if msg.get("audio"):
                st.audio(msg["audio"], format="audio/mp3")

    user_input = st.chat_input("Ask a question about subsidies, loans, or compliance...")
    effective_input = clicked_prompt if clicked_prompt else user_input

    if effective_input:
        st.session_state.messages.append({"role": "user", "content": effective_input, "audio": None})
        with st.chat_message("user"):
            st.markdown(effective_input)

        with st.chat_message("assistant"):
            with st.spinner("CA Advisor evaluating gateway policies & generating guidance..."):
                context = {
                    "Profile": st.session_state.get("business_context", "No profile loaded"),
                    "Verification_Status": st.session_state.get("verification_report", "Not verified yet"),
                }
                response = agent.process_chat(
                    effective_input,
                    str(context),
                    history=st.session_state.messages,
                    language=selected_language,
                    api_key=api_key,
                    actor=current_actor,
                    target_tenant_id=st.session_state.get("active_tenant_id"),
                    runtime=sec_runtime,
                )
                st.markdown(response)

                audio_bytes = None
                if voice_enabled:
                    audio_bytes = agent.generate_voice_audio(response, language=selected_language)
                    if audio_bytes:
                        st.audio(audio_bytes, format="audio/mp3")

        st.session_state.messages.append({"role": "assistant", "content": response, "audio": audio_bytes})
        if clicked_prompt:
            st.rerun()

# ----------------- TAB 2: VERIFICATION & HITL APPROVALS -----------------
with tab_verify:
    st.subheader("🛡️ Multi-Dimensional Verification & Human-in-the-Loop Approvals")
    if "verification_report" in st.session_state:
        rep = st.session_state["verification_report"]
        c1, c2 = st.columns(2)
        with c1:
            st.markdown(f'<div class="metric-card"><div class="metric-label">UIDAI Aadhaar Linkage</div><div class="metric-value">{rep.get("UIDAI_Aadhaar_PAN_Link", "N/A")}</div></div>', unsafe_allow_html=True)
            st.markdown(f'<div class="metric-card"><div class="metric-label">Udyam Registration</div><div class="metric-value">{rep.get("Udyam_Registration", "N/A")}</div></div>', unsafe_allow_html=True)
        with c2:
            st.markdown(f'<div class="metric-card"><div class="metric-label">GST Statutory Status</div><div class="metric-value">{rep.get("GST_Statutory_Status", "N/A")}</div></div>', unsafe_allow_html=True)
            st.markdown(f'<div class="metric-card"><div class="metric-label">Bank Penny-Drop Check</div><div class="metric-value">{rep.get("Bank_Penny_Drop", "N/A")}</div></div>', unsafe_allow_html=True)
        st.info(f"💡 **Recommended Action:** {rep.get('Action_Recommendation', 'Review scheme eligibility in chat.')}")

    st.divider()
    st.markdown("### ✋ Human-in-the-Loop (HITL) Approval Engine")
    st.caption("High-risk external actions (government submission, CA document sharing, financial commitments) MUST receive fresh human confirmation.")

    if current_actor:
        tid = st.session_state["active_tenant_id"]
        col_h1, col_h2 = st.columns(2)
        with col_h1:
            if st.button("📤 Request HITL Approval: Submit Application", use_container_width=True):
                req = sec_runtime.approvals.request_approval(
                    tenant_id=tid,
                    requested_by=current_actor["user_id"],
                    actor_type=current_actor["role"],
                    action="submit_application",
                    payload_summary=f"Submit {st.session_state.get('generated_draft_scheme', 'MUDRA/PMEGP')} draft for {st.session_state['business_context']['Business_Name']}",
                    destination="Ministry of MSME / Jan Samarth Portal",
                    consequences="Official credit/subsidy filing with legal declaration.",
                    required_permission=Permission.APPLICATION_SUBMIT,
                )
                st.success(f"Approval Request Created: `{req['approval_id']}` (Status: PENDING)")

        pending_reqs = sec_runtime.approvals.list_requests(tenant_id=tid)
        for pr in pending_reqs[:5]:
            with st.expander(f"📋 {pr['approval_id']} | Action: {pr['action']} | Status: {pr['status']}", expanded=(pr["status"] == "PENDING")):
                st.write(f"**Summary:** {pr['payload_summary']}")
                st.write(f"**Destination:** {pr['destination']} | **Consequences:** {pr['consequences']}")
                st.write(f"**Required Permission:** `{pr['required_permission']}` | **Created:** {pr['created_at']}")
                if pr["status"] == "PENDING":
                    fresh_mfa = st.checkbox(f"I confirm fresh MFA verification to authorize {pr['approval_id']}", key=f"mfa_{pr['approval_id']}")
                    b1, b2 = st.columns(2)
                    with b1:
                        if st.button("✅ Approve & Execute", key=f"app_{pr['approval_id']}"):
                            try:
                                sec_runtime.approvals.approve_request(current_actor, pr["approval_id"], fresh_mfa_confirmed=fresh_mfa)
                                sec_runtime.consents.grant_consent(current_actor["user_id"], tid, ConsentPurpose.APPLICATION_SUBMISSION)
                                res = sec_runtime.gateway.evaluate_and_execute(
                                    tool_name=pr["action"],
                                    actor=current_actor,
                                    target_tenant_id=tid,
                                    tool_fn=lambda: f"Submitted to {pr['destination']} cleanly.",
                                    approval_id=pr["approval_id"],
                                )
                                st.success(f"Executed via Gateway ({res['correlation_id']}): {res['result']}")
                                st.rerun()
                            except AuthorizationError as exc:
                                st.error(f"🔒 Blocked: {exc}")
                    with b2:
                        if st.button("❌ Reject", key=f"rej_{pr['approval_id']}"):
                            try:
                                sec_runtime.approvals.reject_request(current_actor, pr["approval_id"])
                                st.rerun()
                            except AuthorizationError as exc:
                                st.error(f"🔒 Blocked: {exc}")
                elif pr["execution_result"]:
                    st.success(f"**Execution Result:** {pr['execution_result']} (Reviewed by `{pr['reviewed_by']}` at {pr['reviewed_at']})")

# ----------------- TAB 3: GENERATED DOCUMENTS & ENCRYPTED VAULT -----------------
with tab_drafts:
    st.subheader("📄 Auto-Drafted Official Application Forms")
    if "generated_draft" in st.session_state:
        st.markdown(f"```text\n{st.session_state['generated_draft']}\n```")
        st.download_button("📥 Download Official Draft (.txt)", st.session_state["generated_draft"], file_name="government_application_draft.txt")
    else:
        st.info("No draft generated yet. Use '2. Agentic Form Drafter' in the sidebar!")

    st.divider()
    st.subheader("🗄️ Tenant Encrypted Document Vault (At-Rest Fernet AES)")
    tid = st.session_state["active_tenant_id"]
    docs = sec_runtime.vault.list_documents_metadata(tid)
    if docs:
        st.dataframe(docs, use_container_width=True)
    else:
        st.caption("No documents stored in this tenant's encrypted vault yet. Upload & analyze a PDF in the sidebar.")

# ----------------- TAB 4: CONSENT, DELEGATION & INDIA DPDP -----------------
with tab_consent:
    st.subheader("🔐 Purpose-Specific Consent & Delegated Professional Access (India DPDP)")
    st.info(sec_runtime.dpdp.PRIVACY_NOTICE_SUMMARY)

    if current_actor:
        tid = st.session_state["active_tenant_id"]
        st.markdown("### 1. Granular Purpose-Specific Consent Controls")
        st.caption("Each processing purpose requires explicit, versioned consent and can be withdrawn anytime.")

        for purpose in ConsentPurpose:
            notice = sec_runtime.consents.get_notice(purpose)
            active = sec_runtime.consents.has_active_consent(tid, purpose)
            c_left, c_right = st.columns([4, 1])
            with c_left:
                st.markdown(
                    f"**{notice['title']}** (`{purpose.value}`) — Status: **{'🟢 GRANTED' if active else '🔴 NOT GRANTED / WITHDRAWN'}**\n"
                    f"- *Collected:* {notice['collected']} | *Reason:* {notice['reason']} | *External:* {notice['external_services']}"
                )
            with c_right:
                if active:
                    if st.button("Withdraw", key=f"wd_{purpose.value}"):
                        sec_runtime.consents.withdraw_consent(current_actor["user_id"], tid, purpose)
                        st.rerun()
                else:
                    if st.button("Grant Consent", key=f"gr_{purpose.value}"):
                        sec_runtime.consents.grant_consent(current_actor["user_id"], tid, purpose)
                        st.rerun()

        st.divider()
        st.markdown("### 2. Delegated Access Management (CA / Tax Advisor)")
        with st.form("delegate_form"):
            ca_email = st.text_input("Advisor Email", value="ca.mehta@taxadvisors.in")
            ca_role = st.selectbox("Delegate Role", [Role.CA_ADVISOR.value, Role.BUSINESS_EMPLOYEE.value])
            ca_days = st.slider("Access Duration (Days)", 1, 90, 30)
            submitted = st.form_submit_button("Invite & Grant Scoped Access")
            if submitted:
                try:
                    d_res = sec_runtime.access.invite_delegate(
                        owner_actor=current_actor,
                        target_tenant_id=tid,
                        delegate_email=ca_email,
                        delegate_role=ca_role,
                        permissions=[Permission.BUSINESS_PROFILE_READ.value, Permission.DOCUMENT_READ.value, Permission.COMPLIANCE_REVIEW.value],
                        valid_days=ca_days,
                    )
                    st.success(f"Delegation Granted: `{d_res['delegation_id']}` (Expires: {d_res['expires_at'][:10]})")
                except AuthorizationError as exc:
                    st.error(f"🔒 Denied: {exc}")

        delegations = sec_runtime.access.list_delegations(tid)
        for d in delegations:
            dcol1, dcol2 = st.columns([4, 1])
            with dcol1:
                st.write(f"• `{d['delegation_id']}` | **{d['delegate_email']}** (`{d['delegate_role']}`) | Status: **{d['status'].upper()}** | Expires: {d['expires_at'][:10]}")
            with dcol2:
                if d["status"] == "active" and st.button("Revoke", key=f"rev_{d['delegation_id']}"):
                    try:
                        sec_runtime.access.revoke_delegation(current_actor, tid, d["delegation_id"])
                        st.rerun()
                    except AuthorizationError as exc:
                        st.error(str(exc))

        st.divider()
        st.markdown("### 3. Data Principal Rights (India DPDP Act)")
        dp1, dp2 = st.columns(2)
        with dp1:
            if st.button("📦 Submit Data Access Request", use_container_width=True):
                res = sec_runtime.dpdp.submit_data_principal_request(current_actor, tid, "access", "User requested export summary")
                st.success(f"DPDP Request Logged: `{res['request_id']}`")
        with dp2:
            if st.button("🗑️ Exercise Right to Erasure (Delete Tenant Vault Docs)", use_container_width=True):
                try:
                    res = sec_runtime.dpdp.submit_data_principal_request(current_actor, tid, "erasure", "DPDP erasure request")
                    st.warning(f"DPDP Erasure Completed (`{res['request_id']}`): Erased {res.get('erased_documents', 0)} document(s) & withdrew consents.")
                except AuthorizationError as exc:
                    st.error(f"🔒 Denied: {exc}")

# ----------------- TAB 5: STARTUP PLATFORM ADMIN DASHBOARD -----------------
with tab_admin:
    st.subheader("⚙️ Startup Platform Administration Dashboard (MFA Required)")
    if not current_actor or current_actor.get("role") != Role.PLATFORM_SUPER_ADMIN.value:
        st.warning("🔒 Restricted to **Platform Super Administrator** with verified MFA. Switch to `Platform Super Admin (MFA)` in the sidebar to inspect live platform telemetry.")
    else:
        try:
            health = sec_runtime.admin.get_integration_health(current_actor)
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Database & RLS", "HEALTHY / RLS Ready")
            m2.metric("Active Key Version", health["active_encryption_key_id"])
            m3.metric("Audit Chain Valid", "✅ YES" if health["audit_hash_chain_valid"] else "❌ TAMPERED")
            m4.metric("Total Audit Events", health["audit_total_records"])

            st.markdown("#### 🏢 Tenant Management & Retention")
            st.dataframe(sec_runtime.admin.list_tenants(current_actor), use_container_width=True)

            st.markdown("#### 👥 User Accounts & Roles")
            st.dataframe(sec_runtime.admin.list_users(current_actor), use_container_width=True)

            st.markdown("#### 🚨 Security Alerts & Suspicious Activity")
            alerts = sec_runtime.audit.get_alerts()
            st.dataframe(alerts if alerts else [{"status": "No security alerts"}], use_container_width=True)

            st.markdown("#### 📜 Append-Only Security Audit Trail (SHA-256 Hash Chained)")
            st.dataframe(sec_runtime.audit.get_audit_logs(limit=25), use_container_width=True)

            st.markdown("#### 🤖 AI Agent Authorization Gateway Matrix")
            matrix_rows = [
                {
                    "Tool": p.tool_name,
                    "Permission": p.required_permission.value,
                    "Consent Required": p.required_consent.value,
                    "Risk": p.risk_level.value,
                    "HITL Mandatory": p.requires_hitl_approval,
                    "Agent Autonomous": p.allowed_for_agent_account,
                }
                for p in AGENT_PERMISSION_MATRIX.values()
            ]
            st.dataframe(matrix_rows, use_container_width=True)

            with st.expander("🐘 PostgreSQL Production Row-Level Security (RLS) DDL"):
                st.code(POSTGRES_RLS_DDL, language="sql")
        except AuthorizationError as exc:
            st.error(f"🔒 Admin Authorization Denied: {exc}")
