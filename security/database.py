"""Multi-tenant database schema, append-only audit triggers, and PostgreSQL RLS DDL."""

import os
import sqlite3
from typing import Optional


DEFAULT_SECURITY_DB = os.path.join(os.path.dirname(os.path.dirname(__file__)), "agentos_security.db")


POSTGRES_RLS_DDL = """
-- Production PostgreSQL Multi-Tenant Row-Level Security (RLS) Policies
-- Requires setting: SET LOCAL app.current_tenant_id = '<tenant_uuid>';

CREATE EXTENSION IF NOT EXISTS pgcrypto;

ALTER TABLE tenant_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE delegations ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation_documents ON tenant_documents
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

CREATE POLICY tenant_isolation_consents ON consents
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

CREATE POLICY tenant_isolation_delegations ON delegations
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));

CREATE POLICY tenant_isolation_approvals ON approval_requests
    USING (tenant_id = current_setting('app.current_tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.current_tenant_id', true));
"""


class SecurityDatabase:
    """Thread-safe SQLite storage layer with multi-tenant isolation & append-only audit log."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or DEFAULT_SECURITY_DB
        self.init_schema()

    def connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_schema(self) -> None:
        conn = self.connect()
        cur = conn.cursor()

        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                business_name TEXT NOT NULL,
                owner_user_id TEXT,
                sector TEXT,
                turnover TEXT,
                location TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                retention_days INTEGER NOT NULL DEFAULT 365,
                rls_enforced INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS users (
                user_id TEXT PRIMARY KEY,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT NOT NULL,
                email_verified INTEGER NOT NULL DEFAULT 0,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                mfa_enabled INTEGER NOT NULL DEFAULT 0,
                mfa_secret_kid TEXT,
                mfa_secret_enc TEXT,
                oauth_provider TEXT,
                oauth_sub TEXT,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                last_login_ip TEXT,
                last_login_device TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
            );

            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                device_info TEXT NOT NULL,
                ip_address TEXT NOT NULL,
                mfa_verified INTEGER NOT NULL DEFAULT 0,
                auth_method TEXT NOT NULL DEFAULT 'password',
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                last_active_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS login_rate_limits (
                identifier TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL DEFAULT 0,
                window_start TEXT NOT NULL,
                blocked_until TEXT
            );

            CREATE TABLE IF NOT EXISTS one_time_tokens (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                token_type TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                used INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS consents (
                consent_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                purpose TEXT NOT NULL,
                consent_version TEXT NOT NULL,
                data_categories TEXT NOT NULL,
                processing_operations TEXT NOT NULL,
                external_services TEXT NOT NULL,
                granted INTEGER NOT NULL DEFAULT 1,
                granted_at TEXT NOT NULL,
                withdrawn_at TEXT,
                ip_address TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id),
                FOREIGN KEY (user_id) REFERENCES users(user_id)
            );

            CREATE TABLE IF NOT EXISTS delegations (
                delegation_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                granted_by_user_id TEXT NOT NULL,
                delegate_user_id TEXT,
                delegate_email TEXT NOT NULL,
                delegate_role TEXT NOT NULL,
                permissions_json TEXT NOT NULL,
                resource_scope TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'active',
                starts_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                revoked_at TEXT,
                notification_sent INTEGER NOT NULL DEFAULT 1,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
            );

            CREATE TABLE IF NOT EXISTS tenant_documents (
                doc_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                uploaded_by TEXT NOT NULL,
                filename TEXT NOT NULL,
                doc_type TEXT NOT NULL,
                key_id TEXT NOT NULL,
                encrypted_content TEXT NOT NULL,
                aadhaar_masked TEXT,
                retention_until TEXT NOT NULL,
                deleted_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
            );

            CREATE TABLE IF NOT EXISTS approval_requests (
                approval_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                actor_type TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_id TEXT,
                payload_summary TEXT NOT NULL,
                destination TEXT NOT NULL,
                consequences TEXT NOT NULL,
                required_permission TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                reviewed_by TEXT,
                reviewed_at TEXT,
                fresh_mfa_verified INTEGER NOT NULL DEFAULT 0,
                execution_result TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id)
            );

            CREATE TABLE IF NOT EXISTS security_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                correlation_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                actor_role TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource TEXT NOT NULL,
                decision TEXT NOT NULL,
                outcome TEXT NOT NULL,
                ip_address TEXT,
                metadata_json TEXT,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                timestamp TEXT NOT NULL
            );

            CREATE TRIGGER IF NOT EXISTS prevent_audit_update
            BEFORE UPDATE ON security_audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'Audit logs are append-only: UPDATE forbidden');
            END;

            CREATE TRIGGER IF NOT EXISTS prevent_audit_delete
            BEFORE DELETE ON security_audit_logs
            BEGIN
                SELECT RAISE(ABORT, 'Audit logs are append-only: DELETE forbidden');
            END;

            CREATE TABLE IF NOT EXISTS security_alerts (
                alert_id TEXT PRIMARY KEY,
                tenant_id TEXT,
                user_id TEXT,
                severity TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                description TEXT NOT NULL,
                resolved INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS dpdp_requests (
                request_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                request_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                notes TEXT,
                created_at TEXT NOT NULL,
                completed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS support_tickets (
                ticket_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                authorized_by_user_id TEXT NOT NULL,
                support_user_id TEXT NOT NULL,
                reason TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.commit()
        conn.close()

    @staticmethod
    def get_postgres_rls_ddl() -> str:
        return POSTGRES_RLS_DDL
