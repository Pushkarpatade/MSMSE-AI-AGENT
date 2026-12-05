"""Enterprise Authentication: OAuth2/OIDC (Keycloak & Google), MFA, Rate Limiting, & Session Management."""

import base64
import datetime
import hashlib
import secrets
import urllib.parse
import uuid
from typing import Dict, List, Optional, Tuple

from .audit import AuditLogger
from .crypto import (
    KeyManager,
    compute_totp,
    generate_totp_secret,
    hash_password,
    hash_token,
    verify_password,
    verify_totp,
)
from .database import SecurityDatabase
from .rbac import Role


MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
RATE_LIMIT_MAX_ATTEMPTS = 8
RATE_LIMIT_WINDOW_SECONDS = 300
SESSION_TTL_MINUTES = 480


class AuthenticationError(Exception):
    """Raised when authentication, MFA, rate-limit, or session verification fails."""


class AuthService:
    """Identity & Session engine supporting OIDC (Keycloak/Google), Password+MFA, and device tracking."""

    def __init__(self, db: SecurityDatabase, km: KeyManager, audit: AuditLogger):
        self.db = db
        self.km = km
        self.audit = audit
        self._oidc_pending_states: Dict[str, Dict] = {}

    @staticmethod
    def _utc_now() -> datetime.datetime:
        return datetime.datetime.now(datetime.timezone.utc)

    # ---------------- TENANT & USER REGISTRATION ----------------

    def create_tenant(
        self,
        business_name: str,
        sector: str = "MSME",
        turnover: str = "N/A",
        location: str = "India",
        tenant_id: Optional[str] = None,
    ) -> str:
        tid = tenant_id or f"TEN-{uuid.uuid4().hex[:10].upper()}"
        now = self._utc_now().isoformat()
        conn = self.db.connect()
        try:
            conn.execute(
                """
                INSERT OR IGNORE INTO tenants (tenant_id, business_name, sector, turnover, location, status, retention_days, rls_enforced, created_at)
                VALUES (?, ?, ?, ?, ?, 'active', 365, 1, ?)
                """,
                (tid, business_name, sector, turnover, location, now),
            )
            conn.commit()
        finally:
            conn.close()
        return tid

    def register_user(
        self,
        email: str,
        full_name: str,
        password: str,
        role: str,
        tenant_id: str,
        enable_mfa: bool = True,
        auto_verify_email: bool = False,
        oauth_provider: Optional[str] = None,
        oauth_sub: Optional[str] = None,
    ) -> Dict:
        email_clean = email.lower().strip()
        if role not in {r.value for r in Role}:
            raise ValueError(f"Invalid role: {role}")

        pw_hash = hash_password(password)
        user_id = f"USR-{uuid.uuid4().hex[:10].upper()}"
        now = self._utc_now()

        mfa_kid = None
        mfa_enc = None
        mfa_secret_plain = None
        if enable_mfa:
            mfa_secret_plain = generate_totp_secret()
            mfa_kid, mfa_enc = self.km.encrypt_at_rest(mfa_secret_plain)

        verify_token_raw = secrets.token_urlsafe(32)
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT tenant_id FROM tenants WHERE tenant_id = ?", (tenant_id,))
            if not cur.fetchone():
                raise ValueError(f"Unknown tenant_id: {tenant_id}")

            conn.execute(
                """
                INSERT INTO users
                (user_id, email, full_name, email_verified, password_hash, role, tenant_id, mfa_enabled, mfa_secret_kid, mfa_secret_enc, oauth_provider, oauth_sub, status, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
                """,
                (
                    user_id,
                    email_clean,
                    full_name.strip(),
                    1 if auto_verify_email else 0,
                    pw_hash,
                    role,
                    tenant_id,
                    1 if enable_mfa else 0,
                    mfa_kid,
                    mfa_enc,
                    oauth_provider,
                    oauth_sub,
                    now.isoformat(),
                ),
            )

            # Set owner_user_id on tenant if registering MSME Business Owner
            if role == Role.MSME_BUSINESS_OWNER.value:
                conn.execute(
                    "UPDATE tenants SET owner_user_id = ? WHERE tenant_id = ? AND owner_user_id IS NULL",
                    (user_id, tenant_id),
                )

            if not auto_verify_email:
                conn.execute(
                    """
                    INSERT INTO one_time_tokens (token_hash, user_id, token_type, expires_at, used)
                    VALUES (?, ?, 'email_verify', ?, 0)
                    """,
                    (hash_token(verify_token_raw), user_id, (now + datetime.timedelta(hours=24)).isoformat()),
                )

            conn.commit()
        finally:
            conn.close()

        self.audit.log(user_id, role, tenant_id, "USER_REGISTERED", email_clean, "ALLOW", "SUCCESS", metadata={"mfa_enabled": enable_mfa})
        return {
            "user_id": user_id,
            "email": email_clean,
            "role": role,
            "tenant_id": tenant_id,
            "email_verified": auto_verify_email,
            "email_verification_token": None if auto_verify_email else verify_token_raw,
            "mfa_enabled": enable_mfa,
            "totp_secret": mfa_secret_plain,
        }

    def verify_email(self, raw_token: str) -> bool:
        t_hash = hash_token(raw_token)
        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT * FROM one_time_tokens WHERE token_hash = ? AND token_type = 'email_verify' AND used = 0",
                (t_hash,),
            )
            row = cur.fetchone()
            if not row or datetime.datetime.fromisoformat(row["expires_at"]) < now:
                return False
            conn.execute("UPDATE one_time_tokens SET used = 1 WHERE token_hash = ?", (t_hash,))
            conn.execute("UPDATE users SET email_verified = 1 WHERE user_id = ?", (row["user_id"],))
            conn.commit()
            self.audit.log(row["user_id"], "user", "platform", "EMAIL_VERIFIED", row["user_id"], "ALLOW", "SUCCESS")
            return True
        finally:
            conn.close()

    # ---------------- RATE LIMITING & LOCKOUT ----------------

    def _check_and_update_rate_limit(self, identifier: str) -> None:
        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM login_rate_limits WHERE identifier = ?", (identifier,))
            row = cur.fetchone()
            if row:
                if row["blocked_until"]:
                    blocked_until = datetime.datetime.fromisoformat(row["blocked_until"])
                    if blocked_until > now:
                        raise AuthenticationError("Too many authentication attempts. Rate limit active; try again later.")
                win_start = datetime.datetime.fromisoformat(row["window_start"])
                if (now - win_start).total_seconds() > RATE_LIMIT_WINDOW_SECONDS:
                    conn.execute(
                        "UPDATE login_rate_limits SET attempts = 1, window_start = ?, blocked_until = NULL WHERE identifier = ?",
                        (now.isoformat(), identifier),
                    )
                else:
                    new_attempts = row["attempts"] + 1
                    blocked = None
                    if new_attempts > RATE_LIMIT_MAX_ATTEMPTS:
                        blocked = (now + datetime.timedelta(seconds=RATE_LIMIT_WINDOW_SECONDS)).isoformat()
                        self.audit.raise_alert("HIGH", "LOGIN_RATE_LIMIT_EXCEEDED", f"Rate limit triggered for {identifier}")
                        conn.execute(
                            "UPDATE login_rate_limits SET attempts = ?, blocked_until = ? WHERE identifier = ?",
                            (new_attempts, blocked, identifier),
                        )
                        conn.commit()
                        raise AuthenticationError("Too many authentication attempts. Rate limit triggered.")
                    conn.execute(
                        "UPDATE login_rate_limits SET attempts = ? WHERE identifier = ?",
                        (new_attempts, identifier),
                    )
            else:
                conn.execute(
                    "INSERT INTO login_rate_limits (identifier, attempts, window_start) VALUES (?, 1, ?)",
                    (identifier, now.isoformat()),
                )
            conn.commit()
        finally:
            conn.close()

    # ---------------- PASSWORD + MFA LOGIN ----------------

    def login_with_password(
        self,
        email: str,
        password: str,
        totp_code: Optional[str] = None,
        ip_address: str = "127.0.0.1",
        device_info: str = "WebBrowser",
    ) -> Dict:
        email_clean = email.lower().strip()
        self._check_and_update_rate_limit(f"{email_clean}:{ip_address}")

        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE email = ?", (email_clean,))
            user = cur.fetchone()
            if not user:
                self.audit.log("anonymous", "unknown", "platform", "AUTH_LOGIN_FAILED", email_clean, "DENY", "USER_NOT_FOUND", ip_address=ip_address)
                raise AuthenticationError("Invalid email or password.")

            if user["status"] != "active":
                self.audit.log(user["user_id"], user["role"], user["tenant_id"], "AUTH_LOGIN_FAILED", email_clean, "DENY", "ACCOUNT_SUSPENDED", ip_address=ip_address)
                raise AuthenticationError("Account is suspended.")

            if user["locked_until"]:
                locked_until = datetime.datetime.fromisoformat(user["locked_until"])
                if locked_until > now:
                    self.audit.log(user["user_id"], user["role"], user["tenant_id"], "AUTH_LOGIN_BLOCKED", email_clean, "DENY", "ACCOUNT_LOCKED", ip_address=ip_address)
                    raise AuthenticationError("Account temporarily locked due to multiple failed login attempts.")

            if not verify_password(password, user["password_hash"]):
                failed = user["failed_attempts"] + 1
                lock_ts = None
                if failed >= MAX_FAILED_LOGINS:
                    lock_ts = (now + datetime.timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                    self.audit.raise_alert(
                        "HIGH",
                        "ACCOUNT_LOCKOUT",
                        f"Account {email_clean} locked after {failed} failed logins from IP {ip_address}",
                        user["tenant_id"],
                        user["user_id"],
                    )
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, locked_until = ? WHERE user_id = ?",
                    (failed, lock_ts, user["user_id"]),
                )
                conn.commit()
                self.audit.log(user["user_id"], user["role"], user["tenant_id"], "AUTH_LOGIN_FAILED", email_clean, "DENY", "BAD_PASSWORD", ip_address=ip_address)
                raise AuthenticationError("Invalid email or password.")

            if user["email_verified"] == 0:
                self.audit.log(user["user_id"], user["role"], user["tenant_id"], "AUTH_LOGIN_DENIED", email_clean, "DENY", "EMAIL_UNVERIFIED", ip_address=ip_address)
                raise AuthenticationError("Email verification required before signing in.")

            # Verify MFA if enabled
            mfa_verified = False
            if user["mfa_enabled"]:
                if not totp_code:
                    return {
                        "status": "MFA_REQUIRED",
                        "user_id": user["user_id"],
                        "message": "Enter 6-digit TOTP authenticator code to complete login.",
                    }
                secret_plain = self.km.decrypt_at_rest(user["mfa_secret_kid"], user["mfa_secret_enc"])
                if not verify_totp(secret_plain, totp_code):
                    self.audit.log(user["user_id"], user["role"], user["tenant_id"], "AUTH_MFA_FAILED", email_clean, "DENY", "INVALID_TOTP", ip_address=ip_address)
                    raise AuthenticationError("Invalid MFA authenticator code.")
                mfa_verified = True

            # Suspicious login detection: IP or device change
            if user["last_login_ip"] and (user["last_login_ip"] != ip_address or user["last_login_device"] != device_info):
                self.audit.raise_alert(
                    "MEDIUM",
                    "SUSPICIOUS_NEW_DEVICE_OR_IP",
                    f"User {email_clean} signed in from new context ({ip_address}, {device_info})",
                    user["tenant_id"],
                    user["user_id"],
                )

            # Reset failed attempts and issue session
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL, last_login_ip = ?, last_login_device = ? WHERE user_id = ?",
                (ip_address, device_info, user["user_id"]),
            )
            conn.commit()

            return self._create_session_internal(conn, dict(user), mfa_verified, "password+totp" if mfa_verified else "password", ip_address, device_info)
        finally:
            conn.close()

    def _create_session_internal(
        self,
        conn,
        user: Dict,
        mfa_verified: bool,
        auth_method: str,
        ip_address: str,
        device_info: str,
    ) -> Dict:
        now = self._utc_now()
        expires = now + datetime.timedelta(minutes=SESSION_TTL_MINUTES)
        session_id = f"SES-{uuid.uuid4().hex[:12].upper()}"

        conn.execute(
            """
            INSERT INTO sessions (session_id, user_id, tenant_id, device_info, ip_address, mfa_verified, auth_method, expires_at, revoked, created_at, last_active_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
            """,
            (
                session_id,
                user["user_id"],
                user["tenant_id"],
                device_info,
                ip_address,
                1 if mfa_verified else 0,
                auth_method,
                expires.isoformat(),
                now.isoformat(),
                now.isoformat(),
            ),
        )
        conn.commit()

        token = self.km.issue_jwt(
            subject=user["user_id"],
            tenant_id=user["tenant_id"],
            role=user["role"],
            session_id=session_id,
            mfa_verified=mfa_verified,
            ttl_seconds=SESSION_TTL_MINUTES * 60,
        )

        self.audit.log(
            user["user_id"],
            user["role"],
            user["tenant_id"],
            "AUTH_LOGIN_SUCCESS",
            session_id,
            "ALLOW",
            "SUCCESS",
            ip_address=ip_address,
            metadata={"auth_method": auth_method, "device": device_info, "mfa_verified": mfa_verified},
        )
        return {
            "status": "AUTHENTICATED",
            "account_status": user["status"],
            "session_id": session_id,
            "access_token": token,
            "user_id": user["user_id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "tenant_id": user["tenant_id"],
            "mfa_verified": mfa_verified,
            "expires_at": expires.isoformat(),
        }

    # ---------------- OAUTH 2.0 / OIDC (KEYCLOAK & GOOGLE) ----------------

    def oidc_build_authorization_url(self, provider: str, redirect_uri: str) -> Dict[str, str]:
        """Builds an OAuth 2.0 + OIDC Authorization Code + PKCE redirect URL."""
        prov = provider.lower().strip()
        if prov not in {"keycloak", "google"}:
            raise ValueError("Unsupported OIDC provider. Use 'keycloak' or 'google'.")

        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(16)
        code_verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode("ascii")

        self._oidc_pending_states[state] = {
            "provider": prov,
            "nonce": nonce,
            "code_verifier": code_verifier,
            "redirect_uri": redirect_uri,
            "created_at": self._utc_now(),
        }

        base_url = (
            "https://accounts.google.com/o/oauth2/v2/auth"
            if prov == "google"
            else "https://sso.bharatmsme.in/realms/bharatagentic/protocol/openid-connect/auth"
        )
        client_id = "bharat-agentos-google" if prov == "google" else "bharat-agentos-keycloak"
        params = urllib.parse.urlencode(
            {
                "client_id": client_id,
                "response_type": "code",
                "scope": "openid email profile",
                "redirect_uri": redirect_uri,
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        return {"authorization_url": f"{base_url}?{params}", "state": state, "nonce": nonce, "code_verifier": code_verifier}

    def oidc_complete_login(
        self,
        state: str,
        id_token_claims: Dict,
        ip_address: str = "127.0.0.1",
        device_info: str = "OIDC-SSO",
    ) -> Dict:
        """Validates OIDC state, nonce, verified email, and issues a tenant-scoped session."""
        pending = self._oidc_pending_states.pop(state, None)
        if not pending:
            raise AuthenticationError("Invalid or expired OAuth2/OIDC state parameter (CSRF check failed).")

        if id_token_claims.get("nonce") and id_token_claims.get("nonce") != pending["nonce"]:
            raise AuthenticationError("OIDC nonce mismatch.")

        if not id_token_claims.get("email_verified", False):
            raise AuthenticationError("OIDC identity provider did not confirm verified email.")

        email = str(id_token_claims["email"]).lower().strip()
        sub = str(id_token_claims["sub"])
        provider = pending["provider"]

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM users WHERE email = ?", (email,))
            user = cur.fetchone()
            if not user:
                # Auto-provision new MSME Owner tenant via SSO
                tid = self.create_tenant(business_name=id_token_claims.get("org_name", f"{id_token_claims.get('name', 'Enterprise')} MSME"))
                reg = self.register_user(
                    email=email,
                    full_name=id_token_claims.get("name", email.split("@")[0]),
                    password=secrets.token_urlsafe(24),
                    role=Role.MSME_BUSINESS_OWNER.value,
                    tenant_id=tid,
                    enable_mfa=True,
                    auto_verify_email=True,
                    oauth_provider=provider,
                    oauth_sub=sub,
                )
                cur.execute("SELECT * FROM users WHERE user_id = ?", (reg["user_id"],))
                user = cur.fetchone()

            if user["status"] != "active":
                raise AuthenticationError("Account is suspended.")

            mfa_verified = bool(id_token_claims.get("amr_mfa", True))
            return self._create_session_internal(conn, dict(user), mfa_verified, f"oidc:{provider}", ip_address, device_info)
        finally:
            conn.close()

    # ---------------- SESSION VALIDATION & MANAGEMENT ----------------

    def validate_session(self, access_token: str) -> Dict:
        """Validates JWT signature, expiration, DB revocation flag, and user/tenant status."""
        if not access_token:
            raise AuthenticationError("Missing bearer token.")
        try:
            claims = self.km.verify_jwt(access_token)
        except Exception as exc:
            raise AuthenticationError(f"Invalid or expired token: {exc}") from exc

        sid = claims.get("sid")
        uid = claims.get("sub")
        now = self._utc_now()

        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT * FROM sessions WHERE session_id = ? AND user_id = ?", (sid, uid))
            ses = cur.fetchone()
            if not ses:
                raise AuthenticationError("Session not found.")
            if ses["revoked"]:
                raise AuthenticationError("Session has been revoked.")
            if datetime.datetime.fromisoformat(ses["expires_at"]) < now:
                raise AuthenticationError("Session has expired.")

            cur.execute("SELECT * FROM users WHERE user_id = ?", (uid,))
            user = cur.fetchone()
            if not user or user["status"] != "active":
                raise AuthenticationError("User account inactive or suspended.")

            conn.execute("UPDATE sessions SET last_active_at = ? WHERE session_id = ?", (now.isoformat(), sid))
            conn.commit()
            return {
                "user_id": user["user_id"],
                "email": user["email"],
                "full_name": user["full_name"],
                "role": user["role"],
                "tenant_id": user["tenant_id"],
                "session_id": sid,
                "mfa_verified": bool(ses["mfa_verified"]),
                "status": user["status"],
            }
        finally:
            conn.close()

    def expire_session_for_test(self, session_id: str) -> None:
        """Marks a session expired in storage (used for security tests & admin force-expiry)."""
        past = (self._utc_now() - datetime.timedelta(minutes=5)).isoformat()
        conn = self.db.connect()
        try:
            conn.execute("UPDATE sessions SET expires_at = ? WHERE session_id = ?", (past, session_id))
            conn.commit()
        finally:
            conn.close()

    def list_sessions(self, user_id: Optional[str] = None) -> List[Dict]:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            if user_id:
                cur.execute("SELECT * FROM sessions WHERE user_id = ? ORDER BY created_at DESC", (user_id,))
            else:
                cur.execute("SELECT * FROM sessions ORDER BY created_at DESC")
            return [dict(r) for r in cur.fetchall()]
        finally:
            conn.close()

    def revoke_session(self, session_id: str, actor_id: str = "system") -> bool:
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("UPDATE sessions SET revoked = 1 WHERE session_id = ?", (session_id,))
            ok = cur.rowcount > 0
            conn.commit()
        finally:
            conn.close()
        if ok:
            self.audit.log(actor_id, "session_mgr", "platform", "SESSION_REVOKED", session_id, "ALLOW", "SUCCESS")
        return ok

    # ---------------- PASSWORD RESET & RECOVERY ----------------

    def request_password_reset(self, email: str) -> Optional[str]:
        email_clean = email.lower().strip()
        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute("SELECT user_id, tenant_id, role FROM users WHERE email = ?", (email_clean,))
            user = cur.fetchone()
            if not user:
                return None
            raw_token = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT INTO one_time_tokens (token_hash, user_id, token_type, expires_at, used) VALUES (?, ?, 'password_reset', ?, 0)",
                (hash_token(raw_token), user["user_id"], (now + datetime.timedelta(minutes=30)).isoformat()),
            )
            conn.commit()
            self.audit.log(user["user_id"], user["role"], user["tenant_id"], "PASSWORD_RESET_REQUESTED", email_clean, "ALLOW", "SUCCESS")
            return raw_token
        finally:
            conn.close()

    def complete_password_reset(self, raw_token: str, new_password: str) -> bool:
        t_hash = hash_token(raw_token)
        now = self._utc_now()
        conn = self.db.connect()
        try:
            cur = conn.cursor()
            cur.execute(
                "SELECT * FROM one_time_tokens WHERE token_hash = ? AND token_type = 'password_reset' AND used = 0",
                (t_hash,),
            )
            row = cur.fetchone()
            if not row or datetime.datetime.fromisoformat(row["expires_at"]) < now:
                return False
            new_hash = hash_password(new_password)
            conn.execute("UPDATE one_time_tokens SET used = 1 WHERE token_hash = ?", (t_hash,))
            conn.execute("UPDATE users SET password_hash = ?, failed_attempts = 0, locked_until = NULL WHERE user_id = ?", (new_hash, row["user_id"]))
            # Revoke all existing sessions on password change
            conn.execute("UPDATE sessions SET revoked = 1 WHERE user_id = ?", (row["user_id"],))
            conn.commit()
            self.audit.log(row["user_id"], "user", "platform", "PASSWORD_RESET_COMPLETED", row["user_id"], "ALLOW", "SESSIONS_REVOKED")
            return True
        finally:
            conn.close()

    @staticmethod
    def generate_totp_for_secret(secret_b32: str) -> str:
        return compute_totp(secret_b32)
