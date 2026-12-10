package es.in2.vcverifier.sso.it;

import es.in2.vcverifier.sso.domain.model.SsoSession;
import es.in2.vcverifier.sso.domain.model.SsoSessionId;
import es.in2.vcverifier.sso.infrastructure.persistence.SsoSessionJdbcRepository;
import es.in2.vcverifier.support.TenancyTestDatabase;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Connection;
import java.time.Clock;
import java.time.Duration;
import java.util.List;

import static es.in2.vcverifier.support.TenancyTestDatabase.admin;
import static es.in2.vcverifier.support.TenancyTestDatabase.inTenant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * EUD-386: each tenant reads only its own {@code <slug>_verifier}, through the SDK pool ({@code SET LOCAL ROLE} and
 * {@code search_path} per transaction), and V10 leaves no {@code tenant} column in any of them.
 */
class SsoSessionTenantIsolationIT {

    private static final String TENANT_A = "tenant-a";
    private static final String TENANT_B = "tenant-b";
    private static final List<String> SSO_TABLES = List.of("sso_session", "sso_session_client", "sso_audit_event");

    private final SsoSessionJdbcRepository repository =
            new SsoSessionJdbcRepository(TenancyTestDatabase.dataSource(), Clock.systemUTC());

    @BeforeEach
    void clean() {
        admin(TENANT_A).execute("TRUNCATE TABLE sso_session CASCADE");
        admin(TENANT_B).execute("TRUNCATE TABLE sso_session CASCADE");
    }

    @Test
    void aSessionOfTenantA_isNotVisibleNorChangedFromTenantB() {
        SsoSession session = SsoSession.establish(TENANT_A, "holder-isolation", Duration.ofHours(1));
        SsoSessionId id = session.getId();
        inTenant(TENANT_A, () -> {
            repository.save(session);
            repository.recordClientActivity(id, TENANT_A, "client-a");
        });

        inTenant(TENANT_B, () -> {
            assertThat(repository.findById(id)).isEmpty();
            assertThat(repository.findActiveById(id, TENANT_B)).isEmpty();
            assertThat(repository.findActiveByTenantAndHolder(TENANT_B, "holder-isolation")).isEmpty();
            assertThat(repository.findClientsBySession(id, TENANT_B)).isEmpty();
            assertThat(repository.terminateActive(id, TENANT_B)).isZero();
            assertThat(repository.revokeAllByTenant(TENANT_B)).isZero();
        });

        inTenant(TENANT_A, () -> {
            assertThat(repository.findActiveById(id, TENANT_A)).isPresent();
            assertThat(repository.findClientsBySession(id, TENANT_A)).containsExactly("client-a");
        });
    }

    @Test
    void theRepository_refusesATenantOtherThanTheOneOfTheTransaction() {
        SsoSessionId id = SsoSessionId.generate();

        inTenant(TENANT_B, () -> assertThatThrownBy(() -> repository.findActiveById(id, TENANT_A))
                .isInstanceOf(IllegalStateException.class));
    }

    @Test
    void thePoolUserWithoutTenant_cannotReadAnySessionTable() {
        assertThatThrownBy(() -> {
            try (Connection connection = TenancyTestDatabase.dataSource().getConnection()) {
                connection.createStatement().executeQuery("SELECT count(*) FROM \"tenant-a_verifier\".sso_session");
            }
        }).hasMessageContaining("permission denied");
    }

    @Test
    void afterV10_noTenantSchemaHasATenantColumn_andOneActiveSessionPerHolderStays() {
        for (String tenant : TenancyTestDatabase.TENANTS) {
            assertThat(tenantColumns(tenant)).as("tenant column in %s", TenancyTestDatabase.schema(tenant)).isZero();
        }
        assertThat(admin(TENANT_A).queryForObject("""
                SELECT count(*) FROM pg_indexes
                WHERE schemaname = ? AND indexname = 'uq_sso_session_holder_active'
                """, Integer.class, TenancyTestDatabase.schema(TENANT_A))).isEqualTo(1);
    }

    /** M-2 in every tenant schema: V2 creates the write-once trigger in each <slug>_verifier, not only the first. */
    @Test
    void everyTenantSchema_keepsSsoAuditEventWriteOnce() {
        for (String tenant : TenancyTestDatabase.TENANTS) {
            assertThat(admin(tenant).queryForObject("""
                    SELECT count(*) FROM pg_trigger
                    WHERE tgname = 'trg_sso_audit_prevent_mods'
                      AND tgrelid = format('%I.sso_audit_event', ?::text)::regclass
                    """, Integer.class, TenancyTestDatabase.schema(tenant)))
                    .as("write-once trigger in %s", TenancyTestDatabase.schema(tenant)).isEqualTo(1);
        }
        admin(TENANT_B).update("""
                INSERT INTO sso_audit_event (id, event_type, holder_hash, occurred_at)
                VALUES (gen_random_uuid(), 'SSO_TEST', 'holder-write-once', now())
                """);
        assertThatThrownBy(() -> admin(TENANT_B).update(
                "UPDATE sso_audit_event SET message = 'x' WHERE holder_hash = 'holder-write-once'"))
                .hasMessageContaining("write-once");
    }

    /**
     * EC-01: a schema filled by the EUD-385 split has the tables at V9, with the tenant column and no Flyway history.
     * The SDK migrator baselines it, V5 to V9 run as no-ops and V10 drops the column.
     */
    @Test
    void aSchemaFilledByTheSplit_withoutHistory_migratesToV10() {
        String tenant = "tenant-1";
        String schema = TenancyTestDatabase.schema(tenant);
        admin(tenant).execute("DROP SCHEMA \"" + schema + "\" CASCADE");
        admin(tenant).execute("CREATE SCHEMA \"" + schema + "\" AUTHORIZATION eudistack_flyway_user");
        admin(tenant).execute("SET ROLE eudistack_flyway_user");
        try {
            admin(tenant).execute("""
                    SET search_path TO "%s";
                    CREATE TABLE sso_audit_event (id BIGSERIAL PRIMARY KEY, tenant TEXT NOT NULL,
                        event_type TEXT NOT NULL, holder_hash TEXT NOT NULL, occurred_at TIMESTAMPTZ NOT NULL);
                    CREATE TABLE sso_session (id TEXT PRIMARY KEY, tenant TEXT NOT NULL, holder_hash TEXT NOT NULL,
                        established_at TIMESTAMPTZ NOT NULL, expires_at TIMESTAMPTZ NOT NULL, state VARCHAR(32) NOT NULL,
                        last_used_at TIMESTAMPTZ NOT NULL, terminated_at TIMESTAMPTZ, credential_snapshot BYTEA,
                        auth_method VARCHAR(16) NOT NULL DEFAULT 'wallet'
                            CONSTRAINT ck_sso_session_auth_method CHECK (auth_method IN ('wallet', 'x509')),
                        acr TEXT, amr TEXT[], certificate_not_after TIMESTAMPTZ);
                    CREATE UNIQUE INDEX uq_sso_session_tenant_holder_active ON sso_session (tenant, holder_hash)
                        WHERE state = 'ACTIVE';
                    CREATE TABLE sso_session_client (session_id TEXT NOT NULL REFERENCES sso_session(id) ON DELETE CASCADE,
                        tenant TEXT NOT NULL, client_id TEXT NOT NULL, first_seen_at TIMESTAMPTZ NOT NULL,
                        last_used_at TIMESTAMPTZ NOT NULL, PRIMARY KEY (session_id, client_id));
                    INSERT INTO sso_session (id, tenant, holder_hash, established_at, expires_at, state, last_used_at)
                        VALUES ('split-row', 'tenant-1', 'holder-split', now(), now() + interval '1 hour', 'ACTIVE', now());
                    """.formatted(schema));
        } finally {
            admin(tenant).execute("RESET ROLE; SET search_path TO \"" + schema + "\", public");
        }

        TenancyTestDatabase.migrate();

        assertThat(tenantColumns(tenant)).isZero();
        assertThat(inTenant(tenant, () -> repository.findActiveById(SsoSessionId.of("split-row"), tenant)))
                .isPresent();
    }

    private static int tenantColumns(String tenant) {
        return admin(tenant).queryForObject("""
                SELECT count(*) FROM information_schema.columns
                WHERE table_schema = ? AND table_name = ANY (?) AND column_name = 'tenant'
                """, Integer.class, TenancyTestDatabase.schema(tenant), SSO_TABLES.toArray(String[]::new));
    }
}
