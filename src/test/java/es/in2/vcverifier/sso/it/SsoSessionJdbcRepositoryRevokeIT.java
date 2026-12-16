package es.in2.vcverifier.sso.it;

import es.in2.vcverifier.oauth2.infrastructure.config.ClientLoaderConfig;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomErrorResponseHandler;
import es.in2.vcverifier.shared.domain.port.TenantSsoConfigPort;
import es.in2.vcverifier.sso.domain.exception.SsoSessionRepositoryException;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.domain.port.SsoCatalogRepositoryPort;
import es.in2.vcverifier.sso.infrastructure.persistence.SsoSessionJdbcRepository;
import es.in2.vcverifier.verifier.domain.service.ClientRegistryProvider;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;

import static es.in2.vcverifier.support.TenancyTestDatabase.admin;
import static es.in2.vcverifier.support.TenancyTestDatabase.inTenant;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;


@SpringBootTest(properties = {
        "verifier.backend.url=https://localhost",
        "verifier.frontend.portalUrl=https://localhost",
        "spring.security.oauth2.authorizationserver.endpoint.authorization-uri-validation=false"
})
@ActiveProfiles("test")
class SsoSessionJdbcRepositoryRevokeIT {

    private static final String TENANT_A = "tenant-a";
    private static final String TENANT_B = "tenant-b";
    private static final String EMPTY_TENANT = "tenant-1";
    private static final String BLOCK_DELETE_TRIGGER = "sso_session_block_delete";



    @Autowired
    private SsoSessionJdbcRepository sessionRepository;

    @MockitoBean private TenantSsoConfigPort tenantSsoConfigPort;
    @MockitoBean private SsoAuditPort auditPort;
    @MockitoBean private SsoCatalogRepositoryPort ssoCatalogRepositoryPort;
    @MockitoBean private ClientLoaderConfig clientLoaderConfig;
    @MockitoBean private RegisteredClientRepository registeredClientRepository;
    @MockitoBean private DcqlProfileResolver dcqlProfileResolver;
    @MockitoBean private CustomErrorResponseHandler customErrorResponseHandler;
    @MockitoBean private ClientRegistryProvider clientRegistryProvider;

    @BeforeEach
    void setUp() {
        dropBlockDeleteTrigger();
        for (String tenant : new String[] {TENANT_A, TENANT_B, EMPTY_TENANT}) {
            admin(tenant).execute("DELETE FROM sso_session");
        }
    }

    @Test
    void shouldReturnRemovedRowCount() {
        seedSession(TENANT_A, "h1", "ACTIVE");
        seedSession(TENANT_A, "h2", "ACTIVE");
        seedSession(TENANT_A, "h3", "SUPERSEDED");

        int revoked = revokeAll(TENANT_A);

        assertThat(revoked).isEqualTo(3);
        assertThat(countByTenant(TENANT_A)).isZero();
    }

    @Test
    void shouldReturnZero_whenTenantHasNoSessions() {
        seedSession(TENANT_B, "h1", "ACTIVE");

        int revoked = revokeAll(EMPTY_TENANT);

        assertThat(revoked).isZero();
        assertThat(countByTenant(TENANT_B)).isEqualTo(1);
    }

    @Test
    void shouldRevokeOnlyTargetTenant_leavingOthersIntact() {
        seedSession(TENANT_A, "h1", "ACTIVE");
        seedSession(TENANT_A, "h2", "ACTIVE");
        seedSession(TENANT_B, "h1", "ACTIVE");
        seedSession(TENANT_B, "h2", "ACTIVE");
        seedSession(TENANT_B, "h3", "ACTIVE");

        int revoked = revokeAll(TENANT_A);

        assertThat(revoked).isEqualTo(2);
        assertThat(countByTenant(TENANT_A)).isZero();
        assertThat(countByTenant(TENANT_B)).isEqualTo(3);
    }

    @Test
    void shouldRollbackAndPreserveAllRows_whenDeleteFails() {
        seedSession(TENANT_A, "h1", "ACTIVE");
        seedSession(TENANT_A, "h2", "ACTIVE");
        seedSession(TENANT_A, "h3", "ACTIVE");

        installBlockDeleteTrigger();
        try {
            assertThatThrownBy(() -> revokeAll(TENANT_A))
                    .isInstanceOf(SsoSessionRepositoryException.class);

            assertThat(countByTenant(TENANT_A)).isEqualTo(3);
        } finally {
            dropBlockDeleteTrigger();
        }
    }

    // --- helpers ---

    /** As the revocation endpoint does: inside the tenant the filter bound (EUD-386). */
    private int revokeAll(String tenant) {
        return inTenant(tenant, () -> sessionRepository.revokeAllByTenant(tenant));
    }

    private void seedSession(String tenant, String holderHash, String state) {
        OffsetDateTime now = OffsetDateTime.now(ZoneOffset.UTC);
        admin(tenant).update("""
                INSERT INTO sso_session
                    (id, holder_hash, established_at, expires_at, last_used_at, state)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                UUID.randomUUID().toString(), holderHash,
                now, now.plusHours(1), now, state);
    }

    private int countByTenant(String tenant) {
        Integer count = admin(tenant).queryForObject("SELECT COUNT(*) FROM sso_session", Integer.class);
        return count == null ? 0 : count;
    }

    private void installBlockDeleteTrigger() {
        admin(TENANT_A).execute("""
                CREATE OR REPLACE FUNCTION sso_session_fail_on_delete() RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'delete blocked for atomicity test';
                END;
                $$ LANGUAGE plpgsql
                """);
        admin(TENANT_A).execute(
                "CREATE TRIGGER " + BLOCK_DELETE_TRIGGER
                        + " BEFORE DELETE ON sso_session"
                        + " FOR EACH ROW EXECUTE FUNCTION sso_session_fail_on_delete()");
    }

    private void dropBlockDeleteTrigger() {
        admin(TENANT_A).execute(
                "DROP TRIGGER IF EXISTS " + BLOCK_DELETE_TRIGGER + " ON sso_session");
    }
}
