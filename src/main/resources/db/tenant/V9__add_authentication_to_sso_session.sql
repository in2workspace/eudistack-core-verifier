-- EUD-386: idempotent (IF NOT EXISTS, and the check dropped before it is added), so a <slug>_verifier
-- filled by the EUD-385 split, whose tables are already at V9 without Flyway history, migrates.
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS auth_method VARCHAR(16) NOT NULL DEFAULT 'wallet';
ALTER TABLE sso_session DROP CONSTRAINT IF EXISTS ck_sso_session_auth_method;
ALTER TABLE sso_session ADD CONSTRAINT ck_sso_session_auth_method CHECK (auth_method IN ('wallet', 'x509'));
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS acr TEXT;
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS amr TEXT[];
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS certificate_not_after TIMESTAMPTZ;
