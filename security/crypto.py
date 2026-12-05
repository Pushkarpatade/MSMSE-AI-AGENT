"""Cryptographic primitives, password hashing, TOTP MFA, encryption-at-rest, and secret redaction."""

import base64
import datetime
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from typing import Dict, Optional, Tuple

from cryptography.fernet import Fernet, InvalidToken
import jwt


PBKDF2_ITERATIONS = 120_000
JWT_ALGORITHM = "HS256"
JWT_ISSUER = "bharat-msme-agentos"
JWT_AUDIENCE = "bharat-msme-api"


class KeyManager:
    """Manages versioned symmetric encryption keys and JWT signing secrets."""

    def __init__(self, master_secret: Optional[str] = None):
        env_master = master_secret or os.getenv("AGENTOS_MASTER_KEY")
        if not env_master:
            local_key_file = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".local_kms_key")
            if os.path.exists(local_key_file):
                with open(local_key_file, "r", encoding="ascii") as fh:
                    env_master = fh.read().strip()
            if not env_master:
                env_master = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
                try:
                    with open(local_key_file, "w", encoding="ascii") as fh:
                        fh.write(env_master)
                except OSError:
                    pass
            os.environ["AGENTOS_MASTER_KEY"] = env_master
        self._keys: Dict[str, bytes] = {}
        self._active_kid = "v1"
        self._derive_and_register_key("v1", env_master)
        self._jwt_secret = hashlib.sha256(f"jwt:{env_master}".encode("utf-8")).hexdigest()

    def _derive_and_register_key(self, kid: str, raw_secret: str) -> None:
        digest = hashlib.sha256(f"enc:{kid}:{raw_secret}".encode("utf-8")).digest()
        self._keys[kid] = base64.urlsafe_b64encode(digest)

    @property
    def active_key_id(self) -> str:
        return self._active_kid

    def rotate_key(self, new_kid: Optional[str] = None) -> str:
        """Rotates active data encryption key while retaining old keys for decryption."""
        kid = new_kid or f"v{len(self._keys) + 1}"
        new_entropy = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")
        self._derive_and_register_key(kid, new_entropy)
        self._active_kid = kid
        return kid

    def encrypt_at_rest(self, plaintext: str) -> Tuple[str, str]:
        """Encrypts plaintext string with the active key and returns (key_id, ciphertext_b64)."""
        kid = self._active_kid
        cipher = Fernet(self._keys[kid])
        token = cipher.encrypt(plaintext.encode("utf-8")).decode("ascii")
        return kid, token

    def decrypt_at_rest(self, key_id: str, ciphertext: str) -> str:
        """Decrypts ciphertext using the specified key version."""
        key = self._keys.get(key_id)
        if not key:
            raise KeyError(f"Unknown encryption key_id: {key_id}")
        cipher = Fernet(key)
        try:
            return cipher.decrypt(ciphertext.encode("utf-8")).decode("utf-8")
        except InvalidToken as exc:
            raise ValueError("Decryption failed: integrity check or key mismatch") from exc

    def issue_jwt(
        self,
        subject: str,
        tenant_id: str,
        role: str,
        session_id: str,
        mfa_verified: bool,
        ttl_seconds: int = 1800,
    ) -> str:
        """Issues a short-lived signed JWT token for authenticated API calls."""
        now = int(time.time())
        payload = {
            "iss": JWT_ISSUER,
            "aud": JWT_AUDIENCE,
            "sub": subject,
            "tid": tenant_id,
            "role": role,
            "sid": session_id,
            "amr": ["pwd", "totp"] if mfa_verified else ["pwd"],
            "iat": now,
            "exp": now + ttl_seconds,
            "jti": secrets.token_hex(16),
        }
        return jwt.encode(payload, self._jwt_secret, algorithm=JWT_ALGORITHM)

    def verify_jwt(self, token: str) -> Dict:
        """Verifies JWT signature, issuer, audience, and expiration."""
        return jwt.decode(
            token,
            self._jwt_secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
            audience=JWT_AUDIENCE,
        )


def hash_password(password: str) -> str:
    """Hashes a password using PBKDF2-HMAC-SHA256 with a unique 16-byte random salt."""
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long.")
    salt = secrets.token_bytes(16)
    derived = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode()}${base64.b64encode(derived).decode()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifies a plaintext password against a stored PBKDF2 hash in constant time."""
    if not password or not stored_hash or "$" not in stored_hash:
        return False
    try:
        algo, iter_str, salt_b64, hash_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def hash_token(token: str) -> str:
    """Returns a SHA-256 hex digest for verification/reset tokens (never store raw tokens)."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_totp_secret() -> str:
    """Generates a Base32-encoded 160-bit TOTP secret compatible with Google Authenticator / Keycloak."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def compute_totp(secret_b32: str, for_time: Optional[int] = None, step: int = 30, digits: int = 6) -> str:
    """Computes RFC 6238 TOTP 6-digit code."""
    counter = int((for_time if for_time is not None else time.time()) // step)
    key = base64.b32decode(secret_b32.upper(), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10 ** digits)).zfill(digits)


def verify_totp(secret_b32: str, code: str, window: int = 1) -> bool:
    """Verifies a TOTP code allowing +-window time steps to handle clock skew."""
    if not code or not re.fullmatch(r"\d{6}", code.strip()):
        return False
    now = int(time.time())
    clean_code = code.strip()
    for offset in range(-window, window + 1):
        candidate = compute_totp(secret_b32, for_time=now + offset * 30)
        if hmac.compare_digest(candidate, clean_code):
            return True
    return False


def mask_aadhaar(aadhaar: str) -> str:
    """Masks Aadhaar digits leaving only the last 4 digits visible per UIDAI rules."""
    digits = re.sub(r"\D", "", aadhaar or "")
    if len(digits) < 4:
        return "XXXX-XXXX-XXXX"
    return f"XXXX-XXXX-{digits[-4:]}"


def redact_secrets_and_pii(text: str) -> str:
    """Redacts API keys, passwords, OTPs, and raw Aadhaar/PAN numbers before logging or LLM calls."""
    if not text:
        return ""
    redacted = text
    redacted = re.sub(r"\bgsk_[A-Za-z0-9_\-]{10,}\b", "[REDACTED_API_KEY]", redacted)
    redacted = re.sub(r"\bAIza[0-9A-Za-z_\-]{20,}\b", "[REDACTED_API_KEY]", redacted)
    redacted = re.sub(r"(?i)(password|passwd|pwd|pin|otp|cvv|secret|token)\s*[:=]\s*\S+", r"\1=[REDACTED]", redacted)
    redacted = re.sub(r"\b\d{4}[\s\-]?\d{4}[\s\-]?\d{4}\b", "XXXX-XXXX-[MASKED]", redacted)
    redacted = re.sub(r"\b[A-Z]{5}\d{4}[A-Z]\b", "[MASKED_PAN]", redacted)
    return redacted


def secure_delete_file(file_path: str) -> bool:
    """Overwrites a file with random bytes before unlinking to prevent recovery."""
    if not os.path.exists(file_path):
        return False
    size = os.path.getsize(file_path)
    with open(file_path, "r+b") as fh:
        fh.seek(0)
        fh.write(secrets.token_bytes(max(size, 64)))
        fh.flush()
        os.fsync(fh.fileno())
    os.remove(file_path)
    return True
