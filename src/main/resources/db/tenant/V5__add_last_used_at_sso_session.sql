-- EUD-386: IF NOT EXISTS, so a <slug>_verifier filled by the EUD-385 split (tables already at V9, no history) migrates.
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS last_used_at TIMESTAMPTZ;
UPDATE sso_session SET last_used_at = established_at WHERE last_used_at IS NULL;
ALTER TABLE sso_session ALTER COLUMN last_used_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_sso_session_tenant_last_used
    ON sso_session (tenant, last_used_at);
