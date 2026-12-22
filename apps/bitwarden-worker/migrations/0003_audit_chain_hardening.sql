CREATE INDEX IF NOT EXISTS idx_audit_subject_id ON security_audit_logs (subject_hash, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_prev_hash ON security_audit_logs (prev_hash);
