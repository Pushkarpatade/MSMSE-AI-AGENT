"""Production FastAPI Web Server & REST API for Bharat MSME AgentOS (Render-Ready)."""

import base64
import io
import json
import os
from typing import Any, Dict, List, Optional

import PyPDF2
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from agent import BENCHMARK_PROFILES, BharatAgent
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

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
STATIC_DIR = os.path.join(BASE_DIR, "static")
ASSETS_DIR = os.path.join(BASE_DIR, "assets")
os.makedirs(STATIC_DIR, exist_ok=True)
os.makedirs(ASSETS_DIR, exist_ok=True)

app = FastAPI(
    title="Bharat MSME AgentOS",
    description="Enterprise Zero-Trust AI MSME Compliance & Advisory Platform",
    version="2.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
app.mount("/assets", StaticFiles(directory=ASSETS_DIR), name="assets")

sec_runtime = SecurityRuntime()
sec_runtime.seed_demo_environment()
_raw_groq = os.getenv("GROQ_API_KEY", "").strip()
agent = BharatAgent(api_key=None if _raw_groq.lower() in ("", "none", "your_groq_api_key_here") else _raw_groq)

DEMO_PERSONAS = {
    "agro_owner": ("sunil.patil@kisanagro.in", "SunilAgro#2026!", "agro"),
    "textile_owner": ("anjali.sharma@kashisilk.in", "AnjaliSilk#2026!", "textile"),
    "agro_emp": ("employee@kisanagro.in", "EmpAgro#2026!", "agro"),
    "ca": ("ca.mehta@taxadvisors.in", "CaMehta#2026!", "agro"),
    "compliance": ("compliance@bharatmsme.in", "CompOfficer#2026!", "agro"),
    "admin": ("admin@bharatmsme.in", "AdminPass#2026!", "agro"),
    "support": ("support@bharatmsme.in", "SupportPass#2026!", "agro"),
}


class LoginRequest(BaseModel):
    email: str
    password: str
    totp_code: Optional[str] = None


class PersonaRequest(BaseModel):
    persona: str


class OIDCRequest(BaseModel):
    provider: str


class ChatRequest(BaseModel):
    message: str
    tenant_id: str = "TEN-AGRO-001"
    profile_key: str = "agro"
    language: str = "English (Indian Business)"
    voice_enabled: bool = True
    history: List[Dict[str, str]] = []


class DraftRequest(BaseModel):
    scheme_name: str
    tenant_id: str = "TEN-AGRO-001"
    profile_key: str = "agro"


class ConsentToggleRequest(BaseModel):
    tenant_id: str
    purpose: str
    grant: bool


class DelegateInviteRequest(BaseModel):
    tenant_id: str
    delegate_email: str
    delegate_role: str = Role.CA_ADVISOR.value
    valid_days: int = 30


class DelegateRevokeRequest(BaseModel):
    tenant_id: str
    delegation_id: str


class HITLCreateRequest(BaseModel):
    tenant_id: str
    action: str = "submit_application"
    payload_summary: str
    destination: str = "Ministry of MSME / Jan Samarth Portal"


class HITLDecisionRequest(BaseModel):
    approval_id: str
    tenant_id: str
    approve: bool
    fresh_mfa_confirmed: bool = False


class DPDPActionRequest(BaseModel):
    tenant_id: str
    request_type: str
    notes: str = ""


def _get_current_actor(authorization: Optional[str] = Header(default=None)) -> Dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Bearer token.")
    token = authorization.split(" ", 1)[1].strip()
    try:
        return sec_runtime.auth.validate_session(token)
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@app.get("/health")
def health_check() -> Dict[str, str]:
    return {"status": "ok", "service": "Bharat MSME AgentOS"}


@app.get("/", response_class=HTMLResponse)
def serve_home() -> HTMLResponse:
    index_path = os.path.join(STATIC_DIR, "index.html")
    if not os.path.exists(index_path):
        return HTMLResponse("<h1>Bharat MSME AgentOS initializing...</h1>", status_code=200)
    with open(index_path, "r", encoding="utf-8") as fh:
        return HTMLResponse(
            fh.read(),
            status_code=200,
            headers={"Cache-Control": "no-store, no-cache, must-revalidate", "Pragma": "no-cache"},
        )


@app.post("/api/auth/login")
def api_login(req: LoginRequest) -> Dict[str, Any]:
    try:
        res = sec_runtime.auth.login_with_password(
            email=req.email,
            password=req.password,
            totp_code=req.totp_code or None,
            ip_address="web-client",
            device_info="BharatOS-WebUI",
        )
        return res
    except AuthenticationError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc


@app.post("/api/auth/demo-persona")
def api_demo_persona(req: PersonaRequest) -> Dict[str, Any]:
    if req.persona not in DEMO_PERSONAS:
        raise HTTPException(status_code=400, detail="Unknown demo persona.")
    email, password, prof_key = DEMO_PERSONAS[req.persona]
    conn = sec_runtime.db.connect()
    try:
        row = conn.execute(
            "SELECT mfa_enabled, mfa_secret_kid, mfa_secret_enc FROM users WHERE email = ?",
            (email,),
        ).fetchone()
    finally:
        conn.close()

    totp_code = None
    if row and row["mfa_enabled"]:
        secret_plain = sec_runtime.km.decrypt_at_rest(row["mfa_secret_kid"], row["mfa_secret_enc"])
        totp_code = compute_totp(secret_plain)

    sess = sec_runtime.auth.login_with_password(
        email=email,
        password=password,
        totp_code=totp_code,
        ip_address="web-client",
        device_info="BharatOS-HD-WebUI",
    )
    sess["default_profile_key"] = prof_key
    return sess


@app.post("/api/auth/oidc")
def api_oidc(req: OIDCRequest) -> Dict[str, Any]:
    try:
        auth_req = sec_runtime.auth.oidc_build_authorization_url(req.provider, "https://bharat-msme.onrender.com/callback")
        sess = sec_runtime.auth.oidc_complete_login(
            state=auth_req["state"],
            id_token_claims={
                "sub": f"{req.provider}-oidc-001",
                "email": "sunil.patil@kisanagro.in",
                "email_verified": True,
                "name": "Sunil Ramesh Patil",
                "nonce": auth_req["nonce"],
                "amr_mfa": True,
            },
            ip_address="web-client",
            device_info=f"OIDC-{req.provider}",
        )
        sess["default_profile_key"] = "agro"
        return sess
    except (ValueError, AuthenticationError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/auth/me")
def api_me(actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    return actor


@app.post("/api/auth/logout")
def api_logout(actor: Dict = Depends(_get_current_actor)) -> Dict[str, bool]:
    ok = sec_runtime.auth.revoke_session(actor["session_id"], actor_id=actor["user_id"])
    return {"revoked": ok}


@app.get("/api/tenant/state")
def api_tenant_state(
    tenant_id: str = "TEN-AGRO-001",
    profile_key: str = "agro",
    actor: Dict = Depends(_get_current_actor),
) -> Dict[str, Any]:
    prof = BENCHMARK_PROFILES.get(profile_key, BENCHMARK_PROFILES["agro"])
    # Check verification & documents subject to authorization
    verification = agent.verify_government_documents(prof)

    consents = []
    for p in ConsentPurpose:
        notice = sec_runtime.consents.get_notice(p)
        consents.append(
            {
                "purpose": p.value,
                "title": notice["title"],
                "collected": notice["collected"],
                "reason": notice["reason"],
                "external_services": notice["external_services"],
                "granted": sec_runtime.consents.has_active_consent(tenant_id, p),
            }
        )

    return {
        "tenant_id": tenant_id,
        "profile": prof,
        "verification": verification,
        "consents": consents,
        "delegations": sec_runtime.access.list_delegations(tenant_id),
        "approvals": sec_runtime.approvals.list_requests(tenant_id),
        "vault_docs": sec_runtime.vault.list_documents_metadata(tenant_id),
        "privacy_notice": sec_runtime.dpdp.PRIVACY_NOTICE_SUMMARY,
    }


class VoiceRequest(BaseModel):
    text: str
    language: str = "English (Indian Business)"


@app.post("/api/chat")
def api_chat(req: ChatRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    prof = BENCHMARK_PROFILES.get(req.profile_key, BENCHMARK_PROFILES["agro"])
    verification = agent.verify_government_documents(prof)
    ctx_str = str({"Profile": prof, "Verification_Status": verification})
    _key = os.getenv("GROQ_API_KEY", "").strip()
    reply = agent.process_chat(
        req.message,
        ctx_str,
        history=req.history,
        language=req.language,
        api_key=None if _key.lower() in ("", "none", "your_groq_api_key_here") else _key,
        actor=actor,
        target_tenant_id=req.tenant_id,
        runtime=sec_runtime,
    )
    return {"reply": reply}


@app.post("/api/voice")
def api_voice(req: VoiceRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    audio_bytes = agent.generate_voice_audio(req.text, language=req.language)
    audio_b64 = base64.b64encode(audio_bytes).decode("ascii") if audio_bytes else None
    return {"audio_b64": audio_b64}


@app.post("/api/upload-pdf")
async def api_upload_pdf(
    tenant_id: str = Form("TEN-AGRO-001"),
    file: UploadFile = File(...),
    actor: Dict = Depends(_get_current_actor),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    try:
        reader = PyPDF2.PdfReader(io.BytesIO(raw_bytes))
        text = "".join([page.extract_text() or "" for page in reader.pages])
        extracted = agent.extract_document_info(
            text,
            filename=file.filename or "upload.pdf",
            actor=actor,
            target_tenant_id=tenant_id,
            runtime=sec_runtime,
        )
        info_dict = json.loads(extracted)
        if info_dict.get("status") == "REJECTED":
            return {"status": "REJECTED", "error": info_dict.get("error"), "reason": info_dict.get("reason")}

        ver = agent.verify_government_documents(info_dict, actor=actor, target_tenant_id=tenant_id, runtime=sec_runtime)
        vault_res = sec_runtime.vault.store_document(
            actor=actor,
            target_tenant_id=tenant_id,
            filename=file.filename or "msme.pdf",
            doc_type="msme_profile",
            content_json=extracted,
            aadhaar_raw=info_dict.get("Aadhaar_Number", ""),
        )
        return {"status": "APPROVED", "profile": info_dict, "verification": ver, "vault": vault_res}
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"PDF processing error: {exc}") from exc


@app.post("/api/draft")
def api_draft(req: DraftRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, str]:
    prof = BENCHMARK_PROFILES.get(req.profile_key, BENCHMARK_PROFILES["agro"])
    try:
        draft_text = agent.generate_form_draft(
            req.scheme_name,
            prof,
            actor=actor,
            target_tenant_id=req.tenant_id,
            runtime=sec_runtime,
        )
        return {"scheme": req.scheme_name, "draft": draft_text}
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/consent/toggle")
def api_consent_toggle(req: ConsentToggleRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    try:
        purpose = ConsentPurpose(req.purpose)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="Invalid consent purpose") from exc
    if req.grant:
        return sec_runtime.consents.grant_consent(actor["user_id"], req.tenant_id, purpose)
    ok = sec_runtime.consents.withdraw_consent(actor["user_id"], req.tenant_id, purpose)
    return {"purpose": purpose.value, "granted": False, "withdrawn": ok}


@app.post("/api/delegation/invite")
def api_delegate_invite(req: DelegateInviteRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    try:
        return sec_runtime.access.invite_delegate(
            owner_actor=actor,
            target_tenant_id=req.tenant_id,
            delegate_email=req.delegate_email,
            delegate_role=req.delegate_role,
            permissions=[Permission.BUSINESS_PROFILE_READ.value, Permission.DOCUMENT_READ.value, Permission.COMPLIANCE_REVIEW.value],
            valid_days=req.valid_days,
        )
    except (AuthorizationError, ValueError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/delegation/revoke")
def api_delegate_revoke(req: DelegateRevokeRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, bool]:
    try:
        ok = sec_runtime.access.revoke_delegation(actor, req.tenant_id, req.delegation_id)
        return {"revoked": ok}
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/hitl/request")
def api_hitl_request(req: HITLCreateRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    return sec_runtime.approvals.request_approval(
        tenant_id=req.tenant_id,
        requested_by=actor["user_id"],
        actor_type=actor["role"],
        action=req.action,
        payload_summary=req.payload_summary,
        destination=req.destination,
        consequences="External portal filing with legal declaration.",
        required_permission=Permission.APPLICATION_SUBMIT,
    )


@app.post("/api/hitl/decide")
def api_hitl_decide(req: HITLDecisionRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    try:
        if req.approve:
            sec_runtime.approvals.approve_request(actor, req.approval_id, fresh_mfa_confirmed=req.fresh_mfa_confirmed)
            sec_runtime.consents.grant_consent(actor["user_id"], req.tenant_id, ConsentPurpose.APPLICATION_SUBMISSION)
            res = sec_runtime.gateway.evaluate_and_execute(
                tool_name="submit_application",
                actor=actor,
                target_tenant_id=req.tenant_id,
                tool_fn=lambda: "Submitted cleanly via Zero-Trust Gateway.",
                approval_id=req.approval_id,
            )
            return {"status": "EXECUTED", "gateway_result": res}
        return sec_runtime.approvals.reject_request(actor, req.approval_id)
    except (AuthorizationError, ValueError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.post("/api/dpdp/request")
def api_dpdp_request(req: DPDPActionRequest, actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    try:
        return sec_runtime.dpdp.submit_data_principal_request(actor, req.tenant_id, req.request_type, req.notes)
    except (AuthorizationError, ValueError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc


@app.get("/api/admin/overview")
def api_admin_overview(actor: Dict = Depends(_get_current_actor)) -> Dict[str, Any]:
    try:
        health = sec_runtime.admin.get_integration_health(actor)
        return {
            "health": health,
            "tenants": sec_runtime.admin.list_tenants(actor),
            "users": sec_runtime.admin.list_users(actor),
            "alerts": sec_runtime.audit.get_alerts(),
            "audit_logs": sec_runtime.audit.get_audit_logs(limit=25),
            "permission_matrix": [
                {
                    "tool": p.tool_name,
                    "permission": p.required_permission.value,
                    "consent": p.required_consent.value,
                    "risk": p.risk_level.value,
                    "hitl": p.requires_hitl_approval,
                }
                for p in AGENT_PERMISSION_MATRIX.values()
            ],
            "postgres_rls_ddl": POSTGRES_RLS_DDL,
        }
    except AuthorizationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
