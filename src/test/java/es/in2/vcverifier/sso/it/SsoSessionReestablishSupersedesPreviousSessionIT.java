package es.in2.vcverifier.sso.it;

import es.in2.vcverifier.support.TenancyTestDatabase;
import es.in2.vcverifier.oauth2.infrastructure.adapter.SseEmitterStore;
import es.in2.vcverifier.oauth2.infrastructure.config.ClientLoaderConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.config.VerifierTenantDomainFilter;
import es.in2.vcverifier.shared.config.TimeConfig;
import es.in2.vcverifier.shared.domain.port.TenantSsoConfigPort;
import es.in2.vcverifier.sso.application.service.HashingService;
import es.in2.vcverifier.sso.domain.model.SsoSessionTtl;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.domain.port.SsoCatalogRepositoryPort;
import es.in2.vcverifier.sso.domain.port.SsoSessionRepositoryPort;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import es.in2.vcverifier.verifier.domain.service.ClientRegistryProvider;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.rnorth.ducttape.circuitbreakers.StateStore;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@ActiveProfiles("test")
@AutoConfigureMockMvc(addFilters = false)
@Import(TimeConfig.class)
class SsoSessionReestablishSupersedesPreviousSessionIT {

    // vp_token arrives Base64-encoded at the controller (mirrors what a real wallet sends)
    private static final String VP_TOKEN_B64 = Base64.getEncoder().encodeToString(
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0LWhvbGRlciJ9.fakesig"
                    .getBytes(StandardCharsets.UTF_8));



    @Autowired MockMvc mockMvc;
    /** Superuser on tenant-a_verifier: the application pool only reaches it inside a tenant (EUD-386). */
    private final JdbcTemplate jdbcTemplate = TenancyTestDatabase.admin("tenant-a");

    @MockitoBean ClientRegistryProvider clientRegistryProvider;
    @MockitoBean RegisteredClientRepository registeredClientRepository;
    @MockitoBean
    ClientLoaderConfig clientLoaderConfig;

    @MockitoBean SsoAuditPort auditPort;
    @MockitoBean SsoCatalogRepositoryPort ssoCatalogRepositoryPort;
    @MockitoBean TenantSsoConfigPort tenantSsoConfigPort;
    @MockitoBean HashingService hashingService;
    @MockitoBean
    StateStore stateStore;
    @MockitoBean
    CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    @MockitoBean AuthorizationResponseProcessorService authorizationResponseProcessorService;
    @MockitoSpyBean SseEmitterStore sseEmitterStore;
    @Autowired SsoSessionRepositoryPort sessionRepositoryPort;

    @BeforeEach
    void clean() {

        jdbcTemplate.execute("DELETE FROM sso_session");
        reset(auditPort);
        clearInvocations(sseEmitterStore);
        when(tenantSsoConfigPort.resolveTtl(anyString()))
                .thenReturn(SsoSessionTtl.systemDefault());
    }

    @Test
    void reestablish_supersedes_previous_session() throws Exception {

        // -----------------------------
        // 1. TENANT CONFIG OBLIGATORIA
        // -----------------------------
        when(tenantSsoConfigPort.getByTenant(any()))
                .thenReturn(Optional.of(
                        new es.in2.vcverifier.shared.domain.model.TenantSsoConfig(
                                "tenant-a",
                                "example.com",
                                true,
                                new es.in2.vcverifier.shared.domain.model.TenantSsoConfig.SsoTtlConfig(
                                        Duration.ofHours(8),
                                        Duration.ofHours(1)
                                ),
                                java.util.List.of()
                        )
                ));

        // -----------------------------
        // 2. HASHING
        // -----------------------------
        when(hashingService.sha256(any()))
                .thenReturn("hashed-user");

        // -----------------------------
        // 2b. CREDENTIAL CLAIMS (W2 review: establishment is now fail-closed without a
        // verified credential snapshot to encrypt — mirror what a real VP verification
        // returns instead of leaving this mock unstubbed/null).
        // -----------------------------
        // EUD-252: login bound to the browser; "hashed-user" is what the mocked HashingService
        // returns for the browser-binding cookie too.
        when(authorizationResponseProcessorService.handleAuthResponse(any(), any(), any()))
                .thenAnswer(invocation -> CrossDeviceLoginTestSupport.boundResult(
                        new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode().put("sub", "test-holder"),
                        invocation.getArgument(0), "hashed-user"));

        // -----------------------------
        // 3. PRIMERA PETICIÓN
        // -----------------------------
        mockMvc.perform(post("/oid4vp/auth-response")
                        .requestAttr(VerifierTenantDomainFilter.TENANT_ATTRIBUTE, "tenant-a")
                        .param("state", "test-state")
                        .param("vp_token", VP_TOKEN_B64))
                // EUDISTACK-547: POST /oid4vp/auth-response = ACK 200 (redirect vía SSE), no 302.
                .andExpect(status().isOk());
        // EUD-252: the session is established when the browser closes the login.
        CrossDeviceLoginTestSupport.closeInBrowser(mockMvc, sseEmitterStore, "test-state",
                        r -> r.requestAttr(VerifierTenantDomainFilter.TENANT_ATTRIBUTE, "tenant-a"))
                .andExpect(status().is3xxRedirection());

        Integer firstCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sso_session",
                Integer.class
        );

        assertThat(firstCount).isEqualTo(1);

        // -----------------------------
        // 4. SEGUNDA PETICIÓN
        // -----------------------------
        mockMvc.perform(post("/oid4vp/auth-response")
                        .requestAttr(VerifierTenantDomainFilter.TENANT_ATTRIBUTE, "tenant-a")
                        .param("state", "test-state-2")
                        .param("vp_token", VP_TOKEN_B64))
                // EUDISTACK-547: ACK 200 (redirect vía SSE), no 302 — EUD-252: sin cookie para el wallet.
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("Set-Cookie"));
        // EUD-252: the regenerated SSO cookie goes to the browser that closes the login.
        CrossDeviceLoginTestSupport.closeInBrowser(mockMvc, sseEmitterStore, "test-state-2",
                        r -> r.requestAttr(VerifierTenantDomainFilter.TENANT_ATTRIBUTE, "tenant-a"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().exists("Set-Cookie"));

        Integer total = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sso_session",
                Integer.class
        );

        assertThat(total).isEqualTo(2);

        Integer activeCount = jdbcTemplate.queryForObject(
                "SELECT COUNT(*) FROM sso_session WHERE state='ACTIVE'",
                Integer.class
        );

        assertThat(activeCount).isEqualTo(1);
    }
}