#!/usr/bin/env bash
set -euo pipefail

for variable in CONTAINER_IMAGE CONTAINER_NAME DAST_DB_HOST DAST_DB_PORT \
  DAST_DB_NAME DAST_DB_USERNAME DAST_DB_PASSWORD; do
  if [[ -z "${!variable:-}" ]]; then
    echo "::error::Missing required DAST variable: ${variable}"
    exit 1
  fi
done

config_directory="${PWD}/dev-tools/local-config"
for config_file in clients.yaml trusted-issuers.yaml sso-config.yaml dcql-profiles.yaml; do
  if [[ ! -f "${config_directory}/${config_file}" ]]; then
    echo "::error::Missing required Verifier DAST configuration: ${config_directory}/${config_file}"
    exit 1
  fi
done

jdbc_url="jdbc:postgresql://${DAST_DB_HOST}:${DAST_DB_PORT}/${DAST_DB_NAME}"

# Tenancy by role (EUD-386): the Verifier only starts with the platform users, eudistack_app_user for the pool and
# eudistack_flyway_user for the SDK migrator (PlatformDatabaseUsersCheck). DAST_DB_USERNAME is the superuser of the
# CI database: it creates them as the platform does (local-env/postgres/init-databases.sh and seed-db-roles.sql in
# platform-dev), and the role of every tenant in public.tenant_registry, which the workflow seeds with sandbox.
# The SDK migrator creates and migrates <slug>_verifier at start and grants it to role_tenant_<slug>.
# CI-only passwords of a throwaway database.
app_password="dast-app-secret"
flyway_password="dast-flyway-secret"
PGPASSWORD="${DAST_DB_PASSWORD}" psql -v ON_ERROR_STOP=1 -X -q \
  -h "${DAST_DB_HOST}" -p "${DAST_DB_PORT}" -U "${DAST_DB_USERNAME}" -d "${DAST_DB_NAME}" \
  -v db_name="${DAST_DB_NAME}" -v app_password="${app_password}" -v flyway_password="${flyway_password}" <<'SQL'
SELECT format('CREATE ROLE eudistack_flyway_user LOGIN PASSWORD %L', :'flyway_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'eudistack_flyway_user') \gexec
SELECT format('CREATE ROLE eudistack_app_user LOGIN NOINHERIT PASSWORD %L', :'app_password')
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'eudistack_app_user') \gexec
SELECT format('GRANT CREATE ON DATABASE %I TO eudistack_flyway_user', :'db_name') \gexec
GRANT USAGE ON SCHEMA public TO eudistack_app_user, eudistack_flyway_user;
GRANT SELECT ON public.tenant_registry TO eudistack_app_user, eudistack_flyway_user;
SELECT format('CREATE ROLE %I NOLOGIN', 'role_tenant_' || schema_name)
FROM public.tenant_registry
WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'role_tenant_' || schema_name) \gexec
SELECT format('GRANT %I TO eudistack_app_user WITH INHERIT FALSE, SET TRUE', 'role_tenant_' || schema_name)
FROM public.tenant_registry \gexec
SELECT format('GRANT USAGE ON SCHEMA public TO %I', 'role_tenant_' || schema_name)
FROM public.tenant_registry \gexec
SQL

docker run -d --name "${CONTAINER_NAME}" \
  --network host \
  -e SERVER_PORT=8080 \
  -e SPRING_DATASOURCE_URL="${jdbc_url}" \
  -e SPRING_DATASOURCE_USERNAME=eudistack_app_user \
  -e SPRING_DATASOURCE_PASSWORD="${app_password}" \
  -e SPRING_FLYWAY_URL="${jdbc_url}" \
  -e SPRING_FLYWAY_USER=eudistack_flyway_user \
  -e SPRING_FLYWAY_PASSWORD="${flyway_password}" \
  -e VERIFIER_BACKEND_LOCALFILES_CLIENTSPATH=/etc/eudistack/verifier/clients.yaml \
  -e VERIFIER_BACKEND_LOCALFILES_TRUSTEDISSUERSPATH=/etc/eudistack/verifier/trusted-issuers.yaml \
  -e VERIFIER_BACKEND_LOCALFILES_SSOCONFIGPATH=/etc/eudistack/verifier/sso-config.yaml \
  -e VERIFIER_BACKEND_LOCALFILES_DCQLPATH=/etc/eudistack/verifier/dcql-profiles.yaml \
  -e VERIFIER_SSO_CREDENTIAL_ENCRYPTION_KEY=3Cm+63BqBWB7Y/HTa47aD0ZZvsPRIIyxUiGJubKQJR4= \
  -v "${config_directory}:/etc/eudistack/verifier:ro" \
  "${CONTAINER_IMAGE}"
