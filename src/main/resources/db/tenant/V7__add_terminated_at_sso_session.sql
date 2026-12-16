-- US-06 (EUDISTACK-551): columna requerida por terminateActive() (SsoSessionRepositoryPort).
-- Nullable: la mayoria de sesiones nunca transitan por Single Logout (expiran o son superseded).
-- EUD-386: IF NOT EXISTS, idempotent over a schema filled by the EUD-385 split.
ALTER TABLE sso_session ADD COLUMN IF NOT EXISTS terminated_at TIMESTAMPTZ;
