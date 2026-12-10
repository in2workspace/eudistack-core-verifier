package es.in2.vcverifier.sso.it;

import es.in2.vcverifier.support.TenancyTestDatabase;
import es.in2.vcverifier.support.WithTenant;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationContext;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.domain.model.TenantSsoConfig;
import es.in2.vcverifier.shared.domain.port.TenantSsoConfigPort;
import es.in2.vcverifier.sso.application.command.SsoSessionCommand;
import es.in2.vcverifier.sso.application.service.HashingService;
import es.in2.vcverifier.sso.application.workflow.EstablishSsoSessionWorkflow;
import es.in2.vcverifier.sso.application.workflow.ReuseSsoSessionWorkflowImpl;
import es.in2.vcverifier.sso.domain.model.SsoEligibleClient;
import es.in2.vcverifier.sso.domain.model.SsoSession;
import es.in2.vcverifier.sso.domain.model.SsoSessionId;
import es.in2.vcverifier.sso.domain.model.SsoSessionTtl;
import es.in2.vcverifier.sso.domain.model.TenantSsoCatalog;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.domain.port.SsoMetricsPort;
import es.in2.vcverifier.sso.infrastructure.crypto.AesGcmSsoCredentialCipherAdapter;
import es.in2.vcverifier.sso.infrastructure.persistence.SsoSessionJdbcRepository;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import javax.sql.DataSource;
import java.io.PrintWriter;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.logging.Logger;

import static es.in2.vcverifier.sso.SsoTestAuthentications.credential;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * IT — ADR-108/DELTA-02 (US-06 Task 30): round-trip de {@code recordClientActivity} +
 * {@code findClientsBySession} a nivel de repositorio con Postgres real (Testcontainers),
 * y verificación de que los retrofits aditivos de {@code EstablishSsoSessionWorkflow} (Task 28,
 * US-02) y {@code ReuseSsoSessionWorkflowImpl} (Task 29, US-03) pueblan {@code sso_session_client}.
 *
 * No usa {@code @SpringBootTest}: instancia los workflows directamente con un {@link DataSource}
 * real apuntando al contenedor, mismo patrón ligero que {@code SsoDomainTests} pero con BD real
 * en vez de mocks del {@link DataSource}, evitando el arranque completo del contexto Spring
 * (innecesario para esta verificación de persistencia).
 */
@WithTenant("tenant-a")
class SsoSessionClientTrackingIT {


    private static DataSource dataSource;

    @BeforeAll
    static void startContainerAndCreateSchema() throws SQLException {
        dataSource = TenancyTestDatabase.dataSource();
    }


    @BeforeEach
    void cleanTables() throws SQLException {
        TenancyTestDatabase.admin("tenant-a").execute("TRUNCATE TABLE sso_session_client");
        TenancyTestDatabase.admin("tenant-a").execute("TRUNCATE TABLE sso_session CASCADE");
    }

    private SsoSessionJdbcRepository newRepository() {
        return new SsoSessionJdbcRepository(dataSource, Clock.systemUTC());
    }

    /**
     * A fixed 32-byte AES key shared by every {@link AesGcmSsoCredentialCipherAdapter} built in
     * this test, standing in for {@code VERIFIER_SSO_CREDENTIAL_ENCRYPTION_KEY} configured
     * identically across replicas — what makes an encrypted snapshot written by one adapter
     * instance decryptable by another.
     */
    private static BackendConfig fixedKeyBackendConfig() {
        byte[] key32Bytes = new byte[32];
        java.util.Arrays.fill(key32Bytes, (byte) 0x42);
        BackendConfig backendConfig = mock(BackendConfig.class);
        when(backendConfig.getSsoCredentialEncryptionKey())
                .thenReturn(java.util.Base64.getEncoder().encodeToString(key32Bytes));
        return backendConfig;
    }

    // =========================================================
    // ROUND-TRIP A NIVEL DE REPOSITORIO
    // =========================================================

    @Test
    void recordClientActivity_and_findClientsBySession_roundTrip() {
        SsoSessionJdbcRepository repository = newRepository();
        String tenant = "tenant-a";

        SsoSession session = SsoSession.establish(tenant, "holder-hash-1", Duration.ofHours(1));
        repository.save(session);

        repository.recordClientActivity(session.getId(), tenant, "client-a");
        repository.recordClientActivity(session.getId(), tenant, "client-b");

        List<String> clients = repository.findClientsBySession(session.getId(), tenant);

        assertThat(clients).containsExactlyInAnyOrder("client-a", "client-b");
    }

    @Test
    void recordClientActivity_isIdempotentUpsert_noDuplicateRow() throws SQLException {
        SsoSessionJdbcRepository repository = newRepository();
        String tenant = "tenant-a";

        SsoSession session = SsoSession.establish(tenant, "holder-hash-2", Duration.ofHours(1));
        repository.save(session);

        repository.recordClientActivity(session.getId(), tenant, "client-a");
        repository.recordClientActivity(session.getId(), tenant, "client-a");
        repository.recordClientActivity(session.getId(), tenant, "client-a");

        assertThat(TenancyTestDatabase.admin(tenant).queryForObject(
                "SELECT COUNT(*) FROM sso_session_client WHERE session_id = ? AND client_id = 'client-a'",
                Integer.class, session.getId().getValue())).isEqualTo(1);
    }

    @Test
    void findClientsBySession_scopesByTenant_doesNotLeakAcrossTenants() {
        SsoSessionJdbcRepository repository = newRepository();

        SsoSession sessionTenantA = SsoSession.establish("tenant-a", "holder-a", Duration.ofHours(1));
        repository.save(sessionTenantA);
        repository.recordClientActivity(sessionTenantA.getId(), "tenant-a", "client-a");

        // Consultar desde otro tenant no debe devolver el callee: tenant-b lee su propio esquema (EUD-386).
        List<String> clientsForWrongTenant = TenancyTestDatabase.inTenant("tenant-b",
                () -> repository.findClientsBySession(sessionTenantA.getId(), "tenant-b"));

        assertThat(clientsForWrongTenant).isEmpty();
        // Y pedir otro tenant que el de la transacción falla en vez de leer el esquema equivocado.
        assertThatThrownBy(() -> repository.findClientsBySession(sessionTenantA.getId(), "tenant-b"))
                .isInstanceOf(IllegalStateException.class);
    }

    // =========================================================
    // TASK 28 — EstablishSsoSessionWorkflow registra al iniciador
    // =========================================================

    @Test
    void establishSsoSessionWorkflow_execute_recordsInitiatorClientActivity() {
        SsoSessionJdbcRepository repository = newRepository();
        String tenant = "tenant-a";

        TenantSsoConfigPort tenantSsoConfigPort = mock(TenantSsoConfigPort.class);
        SsoAuditPort auditPort = mock(SsoAuditPort.class);
        SsoMetricsPort metricsPort = mock(SsoMetricsPort.class);
        HashingService hashingService = mock(HashingService.class);

        TenantSsoConfig config = mock(TenantSsoConfig.class);
        when(config.ssoEnabled()).thenReturn(true);
        when(tenantSsoConfigPort.getByTenant(tenant)).thenReturn(java.util.Optional.of(config));
        when(tenantSsoConfigPort.resolveTtl(tenant)).thenReturn(SsoSessionTtl.systemDefault());
        when(hashingService.sha256(anyString())).thenReturn("holder-hash-established");

        EstablishSsoSessionWorkflow workflow = new EstablishSsoSessionWorkflow(
                tenantSsoConfigPort, repository, auditPort, metricsPort, hashingService, Clock.systemUTC(),
                new AesGcmSsoCredentialCipherAdapter(fixedKeyBackendConfig(), mock(TenantSsoConfigPort.class)));

        EstablishSsoSessionWorkflow.SsoSessionCookieDescriptor descriptor =
                workflow.execute(new SsoSessionCommand(tenant, "sub-value", "initiator-client", "corr-1",
                        credential("{\"sub\":\"sub-value\"}")));

        assertThat(descriptor).isNotNull();

        List<String> clients = repository.findClientsBySession(
                SsoSessionId.of(descriptor.value()), tenant);

        assertThat(clients).containsExactly("initiator-client");
    }

    // =========================================================
    // TASK 29 — ReuseSsoSessionWorkflowImpl hace upsert del callee en ALLOWED
    // (piggyback en el bloque async throttled: se espera con Awaitility, ya
    // disponible transitivamente vía spring-boot-starter-test — sin nueva dependencia)
    // =========================================================

    @Test
    void reuseSsoSessionWorkflowImpl_allowedReuse_upsertsCalleeClientActivity() {
        SsoSessionJdbcRepository repository = newRepository();
        String tenant = "tenant-a";
        String calleeClientId = "callee-client";

        // Sesión establecida hace 5 min, último uso hace 2 min: idle-valid (< 30 min default)
        // y por encima del throttle de 1 min → dispara el bloque async con el upsert piggyback.
        Instant now = Instant.now();
        Instant establishedAt = now.minus(Duration.ofMinutes(5));
        Instant lastUsedAt = now.minus(Duration.ofMinutes(2));

        SsoSession session = SsoSession.reconstitute(
                SsoSessionId.generate(), tenant, "holder-hash-reuse",
                establishedAt, now.plus(Duration.ofHours(1)), lastUsedAt,
                es.in2.vcverifier.sso.domain.model.SsoSessionState.ACTIVE);

        // ALLOWED requires a credential snapshot from establishment (EUD-149: persisted
        // encrypted alongside the row, not cached in memory) — seed it directly since this
        // test bypasses the real establish flow.
        AesGcmSsoCredentialCipherAdapter credentialCipherPort =
                new AesGcmSsoCredentialCipherAdapter(fixedKeyBackendConfig(), mock(TenantSsoConfigPort.class));
        JsonNode fakeCredential = new ObjectMapper().createObjectNode().put("sub", "holder-hash-reuse");
        session.attachCredentialSnapshot(credentialCipherPort.encrypt(
                tenant, session.getId().getValue(), fakeCredential.toString()));

        repository.save(session);

        TenantSsoConfigPort configPort = mock(TenantSsoConfigPort.class);
        SsoAuditPort auditPort = mock(SsoAuditPort.class);
        SsoMetricsPort metricsPort = mock(SsoMetricsPort.class);
        RegisteredClientRepository registeredClientRepository = mock(RegisteredClientRepository.class);
        AuthorizationResponseProcessorService authorizationResponseProcessorService =
                mock(AuthorizationResponseProcessorService.class);

        TenantSsoConfig config = mock(TenantSsoConfig.class);
        when(config.ssoEnabled()).thenReturn(true);
        when(configPort.getByTenant(tenant)).thenReturn(java.util.Optional.of(config));
        when(configPort.resolveTtl(tenant)).thenReturn(SsoSessionTtl.systemDefault());
        when(configPort.resolveEligibleClients(tenant))
                .thenReturn(TenantSsoCatalog.of(Set.of(SsoEligibleClient.of(calleeClientId))));

        String redirectUri = "https://callee.example/callback";
        RegisteredClient registeredClient = mock(RegisteredClient.class);
        when(registeredClient.getRedirectUris()).thenReturn(Set.of(redirectUri));
        when(registeredClientRepository.findByClientId(calleeClientId)).thenReturn(registeredClient);

        when(authorizationResponseProcessorService.issueCodeForReusedSession(
                anyString(), anyString(), any(), anyString(), any(), any(), any(), any(), any(), any()))
                .thenReturn(redirectUri + "?code=fake-code&state=xyz");

        ReuseSsoSessionWorkflowImpl workflow = new ReuseSsoSessionWorkflowImpl(
                configPort, repository, Clock.systemUTC(), auditPort, metricsPort, registeredClientRepository,
                authorizationResponseProcessorService, credentialCipherPort);

        AuthorizationContext ctx = AuthorizationContext.builder()
                .redirectUri(redirectUri)
                .scope("openid")
                .state("xyz")
                .build();

        ReuseSsoSessionWorkflow.Result result = workflow.reuse(
                tenant, session.getId().getValue(), ctx, calleeClientId, "corr-" + session.getId().getValue());

        assertThat(result.status()).isEqualTo(ReuseSsoSessionWorkflow.Result.Status.ALLOWED);

        // El upsert va piggyback en un CompletableFuture.runAsync sin executor inyectable
        // (retrofit aditivo mínimo, Task 29) — se espera de forma acotada con Awaitility.
        // Awaitility polls from its own thread: the assertion binds the tenant again.
        await().atMost(3, TimeUnit.SECONDS).untilAsserted(() ->
                assertThat(TenancyTestDatabase.inTenant(tenant,
                        () -> repository.findClientsBySession(session.getId(), tenant)))
                        .contains(calleeClientId));
    }

}
