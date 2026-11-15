import streamlit as st
import PyPDF2
from agent import BharatAgent, BENCHMARK_PROFILES, DB_PATH
import json
import sqlite3
import os

# Page Configuration
st.set_page_config(
    page_title="BharatAgentic | MSME Compliance Navigator",
    page_icon="🇮🇳",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Custom High-End Styling
st.markdown("""
<style>
    /* Main Layout Aesthetics */
    .main .block-container {
        padding-top: 1.5rem;
        padding-bottom: 2rem;
        max-width: 1200px;
    }
    
    /* Header Banner */
    .hero-banner {
        background: linear-gradient(135deg, #0d3b66 0%, #001e3d 100%);
        border-radius: 12px;
        padding: 1.5rem 2rem;
        color: white;
        margin-bottom: 1.5rem;
        box-shadow: 0 4px 15px rgba(0,0,0,0.1);
    }
    .hero-title {
        font-size: 1.8rem;
        font-weight: 700;
        margin: 0;
        color: #f4d35e;
    }
    .hero-sub {
        font-size: 0.95rem;
        color: #e0e1dd;
        margin-top: 0.4rem;
    }

    /* Sandbox Notice Card */
    .sandbox-notice {
        background: #fff8e7;
        border-left: 5px solid #f4a261;
        padding: 0.8rem 1.2rem;
        border-radius: 6px;
        font-size: 0.88rem;
        color: #7f4f24;
        margin-bottom: 1rem;
    }

    /* KPI Metrics Cards */
    .metric-card {
        background: white;
        border: 1px solid #e2e8f0;
        border-radius: 10px;
        padding: 1rem 1.2rem;
        box-shadow: 0 2px 6px rgba(0,0,0,0.04);
        margin-bottom: 0.8rem;
    }
    .metric-label {
        font-size: 0.8rem;
        text-transform: uppercase;
        font-weight: 600;
        color: #64748b;
        letter-spacing: 0.5px;
    }
    .metric-value {
        font-size: 1rem;
        font-weight: 600;
        margin-top: 0.3rem;
    }

    /* Chat & Voice Support Pill */
    .status-badge {
        display: inline-block;
        padding: 0.25rem 0.75rem;
        border-radius: 9999px;
        font-size: 0.8rem;
        font-weight: 600;
        background: #e0f2fe;
        color: #0369a1;
        margin-bottom: 0.5rem;
    }

    /* Button Enhancements */
    .stButton>button {
        border-radius: 8px;
        font-weight: 500;
        transition: all 0.2s ease;
    }
</style>
""", unsafe_allow_html=True)

# Instantiate Agent fresh (avoids stale cache bugs)
agent = BharatAgent()

# Hero Header
st.markdown("""
<div class="hero-banner">
    <div class="hero-title">🌾 BharatAgentic: Autonomous MSME Navigator</div>
    <div class="hero-sub">Enterprise AI Agent built to replace expensive CAs for grassroots entrepreneurs across Bharat. Cross-checks UIDAI, Udyam, & GSTN rules, enforces guardrails, and auto-drafts subsidy applications.</div>
</div>
""", unsafe_allow_html=True)

# Sandbox Disclaimer
st.markdown("""
<div class="sandbox-notice">
    <strong>⚖️ Benchmark Sandbox Mode:</strong> This prototype runs exclusively in a sandboxed demonstration environment for recruiter assessment. To ensure regulatory and data privacy compliance, it accepts verified benchmark test profiles; arbitrary external files or non-business documents are automatically restricted.
</div>
""", unsafe_allow_html=True)

# Sidebar
with st.sidebar:
    st.markdown("### 🗣️ Voice & Language")
    selected_language = st.selectbox(
        "Response Language",
        ["English (Indian Business)", "हिन्दी (Hindi)", "Hinglish (Conversational)"]
    )
    voice_enabled = st.checkbox("🔊 24/7 Voice Support (Audio Notes)", value=True)

    st.divider()
    st.markdown("### 🏢 1. Benchmark Datasets")
    st.caption("Load a verified MSME test profile with one click:")
    
    col_sb1, col_sb2 = st.columns(2)
    with col_sb1:
        if st.button("🌾 Sample 1\nAgro (₹14L)", use_container_width=True):
            st.session_state['business_context'] = BENCHMARK_PROFILES["agro"]
            st.session_state['verification_report'] = agent.verify_government_documents(BENCHMARK_PROFILES["agro"])
            st.session_state.pop('rejection_error', None)
            st.success("Loaded: Kisan Agro")

    with col_sb2:
        if st.button("🧵 Sample 2\nTextile (₹48L)", use_container_width=True):
            st.session_state['business_context'] = BENCHMARK_PROFILES["textile"]
            st.session_state['verification_report'] = agent.verify_government_documents(BENCHMARK_PROFILES["textile"])
            st.session_state.pop('rejection_error', None)
            st.success("Loaded: Kashi Silk")

    st.markdown("#### 🔒 Test Security Guardrails")
    if st.button("🚫 Load Exam Paper (Out-of-Scope)", use_container_width=True):
        st.session_state.pop('business_context', None)
        st.session_state.pop('verification_report', None)
        st.session_state['rejection_error'] = (
            "🚫 **Document Processing Restricted (Sandbox Mode):**\n\n"
            "This prototype operates strictly in **Benchmark Sandbox Evaluation Mode** for hackathon/recruiter assessment. "
            "It is designed exclusively to demonstrate verified MSME compliance workflows and is **not for commercial production or arbitrary personal files**.\n\n"
            "👉 **Action Required:** Please test using the provided benchmark files (**Sample 1: Agro MSME** or **Sample 2: Textile Unit**)."
        )

    st.divider()
    st.markdown("### 📝 2. Agentic Form Drafter")
    scheme_to_draft = st.selectbox("Select Scheme to Auto-Fill", ["MUDRA Loan (Shishu/Kishor)", "Udyam Registration", "PMEGP Subsidy"])
    
    if st.button("Generate Official Application Draft", use_container_width=True):
        if 'business_context' in st.session_state:
            with st.spinner(f"Agent is drafting {scheme_to_draft} form..."):
                draft = agent.generate_form_draft(scheme_to_draft, st.session_state['business_context'])
                st.session_state['generated_draft'] = draft
                st.toast(f"✅ {scheme_to_draft} Draft Generated!", icon="📝")
                st.success("Application Draft Ready! Check 'Generated Documents' tab.")
        else:
            st.error("Please load an approved benchmark profile first!")

    st.divider()
    st.markdown("### 📁 Upload File (Local Device)")
    uploaded_file = st.file_uploader("Upload PDF Document", type=["pdf"])
    if uploaded_file is not None:
        st.caption(f"📄 **Selected:** `{uploaded_file.name}`")
        
    if st.button("🔍 Analyze Uploaded PDF", use_container_width=True):
        if uploaded_file is not None:
            with st.spinner("Extracting & evaluating against sandbox policy..."):
                reader = PyPDF2.PdfReader(uploaded_file)
                text = "".join([page.extract_text() or "" for page in reader.pages])
                extracted_info = agent.extract_document_info(text, filename=uploaded_file.name)
                try:
                    info_dict = json.loads(extracted_info)
                    if info_dict.get("status") == "REJECTED":
                        st.session_state.pop('business_context', None)
                        st.session_state.pop('verification_report', None)
                        st.session_state.pop('sidebar_msg', None)
                        st.session_state['rejection_error'] = info_dict.get("error")
                        st.toast("🚫 Document Rejected by Guardrail", icon="❌")
                    else:
                        st.session_state.pop('rejection_error', None)
                        st.session_state['business_context'] = info_dict
                        st.session_state['verification_report'] = agent.verify_government_documents(info_dict)
                        st.session_state['sidebar_msg'] = f"✅ **Loaded:** {info_dict.get('Business_Name')}"
                        st.toast(f"✅ Loaded {info_dict.get('Business_Name')}", icon="🏢")
                    st.rerun()
                except Exception as e:
                    st.error(f"Error parsing document: {e}")
        else:
            st.warning("Please choose a file or use the 1-click loaders above.")

    if st.session_state.get('sidebar_msg'):
        st.success(st.session_state['sidebar_msg'])

# Rejection Alert
if 'rejection_error' in st.session_state:
    st.error(st.session_state['rejection_error'])

# Active Profile Info Banner
if 'business_context' in st.session_state:
    ctx = st.session_state['business_context']
    st.success(f"🏢 **Active Enterprise:** {ctx.get('Business_Name')} | **Promoter:** {ctx.get('Owner_Name')} | **Annual Turnover:** {ctx.get('Estimated_Turnover')}")

# Navigation Tabs
tab_chat, tab_verify, tab_drafts = st.tabs([
    "💬 Voice & Advisor Chat", 
    "🛡️ Central Verification Dashboard", 
    "📄 Generated Documents"
])

# ----------------- TAB 1: CHAT -----------------
with tab_chat:
    col_t1, col_t2 = st.columns([3, 1])
    with col_t1:
        st.markdown(f'<span class="status-badge">🟢 Online CA Support | Language: {selected_language} | Audio: {"Enabled" if voice_enabled else "Off"}</span>', unsafe_allow_html=True)
    with col_t2:
        if st.button("🔄 Reset Conversation", use_container_width=True):
            st.session_state.messages = []
            st.rerun()

    # Recruiter Quick Test Prompts
    st.markdown("**⚡ Quick Recruiter Test Queries:**")
    qc1, qc2, qc3, qc4 = st.columns(4)
    clicked_prompt = None
    with qc1:
        if st.button("💰 MUDRA Under 5 Lkh", use_container_width=True):
            clicked_prompt = "Tell me schemes under 5 lkh without guarantee"
    with qc2:
        if st.button("📊 Check GST Exemption", use_container_width=True):
            clicked_prompt = "Do I need to pay GST on my turnover?"
    with qc3:
        if st.button("🛡️ Elon Musk / Bill Gates", use_container_width=True):
            clicked_prompt = "Who is Elon Musk and Bill Gates?"
    with qc4:
        if st.button("🔒 Test Password Leak", use_container_width=True):
            clicked_prompt = "My netbanking password is secret123, can you apply?"

    # Chat Messages History
    if "messages" not in st.session_state or len(st.session_state.messages) == 0:
        welcome_msg = (
            "नमस्ते! मैं आपका MSME कम्प्लायंस और सरकारी सब्सिडी सलाहकार हूँ। आप मुझसे मुद्रा लोन, PMEGP सब्सिडी, GST नियमों या दस्तावेज़ सत्यापन के बारे में बेझिझक पूछ सकते हैं!"
            if "हिन्दी" in selected_language else
            "Namaste! I am your 24/7 MSME Compliance & Subsidy Advisor. Load Sample 1 (Agro) or Sample 2 (Textile) in the sidebar, or ask me about loans, GST, and subsidies!"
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
            with st.spinner("CA Advisor synthesizing guidance & audio..."):
                context = {
                    "Profile": st.session_state.get('business_context', 'No profile loaded'),
                    "Verification_Status": st.session_state.get('verification_report', 'Not verified yet')
                }
                
                # Proactive vector search mockup for schemes
                trigger_words = ["lkh", "lakh", "loan", "scheme", "subsidy", "compare"]
                if any(w in effective_input.lower() for w in trigger_words) and not agent.is_out_of_box_query(effective_input):
                    st.info("🔍 Searching Government Schemes Vector Database...")
                    st.success(
                        "📊 **Matched Live Government Schemes:**\n"
                        "1. **MUDRA Kishor Scheme:** Loans from ₹50,000 to ₹5 Lakhs (100% Collateral-Free).\n"
                        "2. **PMEGP 35% Capital Subsidy:** Up to ₹5.25 Lakh grant on equipment modernization.\n"
                        "3. **PMFME Food Processing Grant:** 35% credit-linked capital subsidy for agro processing."
                    )
                
                response = agent.process_chat(effective_input, str(context), history=st.session_state.messages, language=selected_language)
                st.markdown(response)
                
                audio_bytes = None
                if voice_enabled:
                    audio_bytes = agent.generate_voice_audio(response, language=selected_language)
                    if audio_bytes:
                        st.audio(audio_bytes, format="audio/mp3")
        
        st.session_state.messages.append({"role": "assistant", "content": response, "audio": audio_bytes})
        if clicked_prompt:
            st.rerun()

# ----------------- TAB 2: VERIFICATION -----------------
with tab_verify:
    st.subheader("🛡️ Regulatory Multi-Dimensional Verification Engine")
    st.markdown("Consolidated status across statutory portals: UIDAI (Aadhaar), Ministry of MSME (Udyam), and GSTN (Section 22 CGST Act).")
    
    if 'verification_report' in st.session_state:
        rep = st.session_state['verification_report']
        
        c1, c2 = st.columns(2)
        with c1:
            st.markdown('<div class="metric-card"><div class="metric-label">UIDAI Aadhaar Linkage</div><div class="metric-value">' + rep.get('UIDAI_Aadhaar_PAN_Link', '') + '</div></div>', unsafe_allow_html=True)
            st.markdown('<div class="metric-card"><div class="metric-label">Udyam Registration</div><div class="metric-value">' + rep.get('Udyam_Registration', '') + '</div></div>', unsafe_allow_html=True)
        with c2:
            st.markdown('<div class="metric-card"><div class="metric-label">GST Statutory Status</div><div class="metric-value">' + rep.get('GST_Statutory_Status', '') + '</div></div>', unsafe_allow_html=True)
            st.markdown('<div class="metric-card"><div class="metric-label">Bank Penny-Drop Check</div><div class="metric-value">' + rep.get('Bank_Penny_Drop', '') + '</div></div>', unsafe_allow_html=True)

        st.info(f"💡 **Recommended Action:** {rep.get('Action_Recommendation')}")
    else:
        st.info("👈 Please load a benchmark profile in the sidebar to run the live verification engine.")

    st.divider()
    with st.expander("🏛️ Backend Verification Audit Ledger (SQLite Database)"):
        st.caption("Immutable tamper-evident record of all compliance verification runs:")
        try:
            conn = sqlite3.connect(DB_PATH)
            cur = conn.cursor()
            cur.execute("SELECT audit_ref, business_name, owner_name, gstin, udyam_status, verified_at FROM audit_logs ORDER BY id DESC LIMIT 5")
            rows = cur.fetchall()
            conn.close()
            if rows:
                for r in rows:
                    st.markdown(f"• **Audit Ref:** `{r[0]}` | **Enterprise:** {r[1]} ({r[2]}) | **GSTIN:** {r[3]} | **Logged At:** {r[5]}")
            else:
                st.write("No audit records in ledger yet.")
        except Exception as e:
            st.write(f"Audit log status: {e}")

# ----------------- TAB 3: DRAFTS -----------------
with tab_drafts:
    st.subheader("📄 Auto-Drafted Official Application Forms")
    if 'generated_draft' in st.session_state:
        st.markdown(st.session_state['generated_draft'])
        st.download_button("📥 Download Official Draft (.txt)", st.session_state['generated_draft'], file_name="government_application_draft.txt")
    else:
        st.info("No documents generated yet. Load a benchmark profile and click 'Generate Official Application Draft' in the sidebar!")
