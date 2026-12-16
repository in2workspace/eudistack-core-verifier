-- EUD-386 (design-adopcion-microservicios.md §5.1): each <slug>_verifier belongs to one tenant, so the tenant
-- column that used to separate the rows of the shared schema goes. It runs in every <slug>_verifier when the new
-- task starts (TenantSchemaFlywayMigrator of the SDK), never in the shared schema: Spring Boot's own Flyway is off.
--
-- The old tasks keep reading the shared schema with their WHERE tenant, which this migration does not touch. The
-- last pass of the EUD-385 split, once this has run, lists the columns without tenant instead of SELECT *.

-- 1. The indexes that led with tenant, recreated without it before the column goes (dropping the column would
--    drop them silently). Only one ACTIVE session per holder: the schema already is of a single tenant.
CREATE UNIQUE INDEX IF NOT EXISTS uq_sso_session_holder_active
    ON sso_session (holder_hash)
    WHERE state = 'ACTIVE';
CREATE INDEX IF NOT EXISTS idx_sso_session_holder_state
    ON sso_session (holder_hash, state);
CREATE INDEX IF NOT EXISTS idx_sso_session_expires
    ON sso_session (expires_at);
CREATE INDEX IF NOT EXISTS idx_sso_session_last_used
    ON sso_session (last_used_at);
CREATE INDEX IF NOT EXISTS idx_sso_audit_event_occurred
    ON sso_audit_event (occurred_at);
-- sso_session_client keeps its primary key (session_id, client_id), which already serves the reads by session.

DROP INDEX IF EXISTS uq_sso_session_tenant_holder_active;
DROP INDEX IF EXISTS idx_sso_session_tenant_holder_state;
DROP INDEX IF EXISTS idx_sso_session_tenant_expires;
DROP INDEX IF EXISTS idx_sso_session_tenant_last_used;
DROP INDEX IF EXISTS idx_sso_audit_event_tenant_occurred;
DROP INDEX IF EXISTS idx_sso_session_client_tenant_session;

-- 2. The column.
ALTER TABLE sso_session DROP COLUMN IF EXISTS tenant;
ALTER TABLE sso_audit_event DROP COLUMN IF EXISTS tenant;
ALTER TABLE sso_session_client DROP COLUMN IF EXISTS tenant;
