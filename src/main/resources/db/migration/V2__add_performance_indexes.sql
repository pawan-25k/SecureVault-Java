-- Indexes for credentials table
CREATE INDEX IF NOT EXISTS idx_credentials_user_id ON credentials(user_id);
CREATE INDEX IF NOT EXISTS idx_credentials_deleted ON credentials(deleted);
CREATE INDEX IF NOT EXISTS idx_credentials_user_deleted ON credentials(user_id, deleted);
CREATE INDEX IF NOT EXISTS idx_credentials_title ON credentials(title);
CREATE INDEX IF NOT EXISTS idx_credentials_username ON credentials(username);
CREATE INDEX IF NOT EXISTS idx_credentials_website ON credentials(website);

-- Indexes for credential_shares table
CREATE INDEX IF NOT EXISTS idx_credential_shares_credential_id ON credential_shares(credential_id);
CREATE INDEX IF NOT EXISTS idx_credential_shares_owner_id ON credential_shares(owner_id);
CREATE INDEX IF NOT EXISTS idx_credential_shares_shared_with_user_id ON credential_shares(shared_with_user_id);
CREATE INDEX IF NOT EXISTS idx_credential_shares_active ON credential_shares(active);
CREATE INDEX IF NOT EXISTS idx_credential_shares_expires_at ON credential_shares(expires_at);
CREATE INDEX IF NOT EXISTS idx_credential_shares_active_shared_with ON credential_shares(active, shared_with_user_id);

-- Indexes for password_history table
CREATE INDEX IF NOT EXISTS idx_password_history_credential_id ON password_history(credential_id);
CREATE INDEX IF NOT EXISTS idx_password_history_credential_version ON password_history(credential_id, version);

-- Indexes for audit_logs table
CREATE INDEX IF NOT EXISTS idx_audit_logs_entity_id ON audit_logs(entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_performed_by ON audit_logs(performed_by);
CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp);