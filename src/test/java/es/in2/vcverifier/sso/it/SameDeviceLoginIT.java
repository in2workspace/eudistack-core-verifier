package es.in2.vcverifier.sso.it;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationCodeData;
import es.in2.vcverifier.oauth2.infrastructure.adapter.SseEmitterStore;
import es.in2.vcverifier.oauth2.infrastructure.config.ClientLoaderConfig;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomErrorResponseHandler;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.domain.model.EligibleClientConfig;
import es.in2.vcverifier.shared.domain.model.TenantSsoConfig;
import es.in2.vcverifier.shared.domain.port.TenantSsoConfigPort;
import es.in2.vcverifier.sso.domain.model.SsoAuditEvent;
import es.in2.vcverifier.sso.domain.model.SsoEligibleClient;
import es.in2.vcverifier.sso.domain.model.SsoSessionTtl;
import es.in2.vcverifier.sso.domain.model.TenantSsoCatalog;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.domain.port.SsoCatalogRepositoryPort;
import es.in2.vcverifier.verifier.domain.model.AuthResponseResult;
import es.in2.vcverifier.verifier.domain.model.dcql.DcqlQuery;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import es.in2.vcverifier.verifier.domain.service.ClientRegistryProvider;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;

import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.VP_NONCE;
import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.startsWith;
import static org.mockito.Mockito.never;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.cookie;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * OpenID4VP 1.0 same-device return (section 8.2, 13.3, 14.2), required by HAIP 1.0 section 5.1.
 *
 * <p>Same production path as {@link CrossDeviceSsoLoginIT} (real /authorize, real same-device request
 * creation, real wallet POST and real close endpoint); only VP cryptographic verification is stubbed.
 * The wallet answers a request whose {@code state} is a random alias of the login and gets a JSON
 * {@code redirect_uri} with a {@code response_code}; the wallet's browser follows it carrying the
 * {@code __Host-sso-tx} cookie of the login.
 *
 * <p>Original description of the cross-device IT this one is modelled on: SSO multi-application with the wallet on ANOTHER device.
 *
 * <p>Drives the real production path end to end — /oidc/authorize (real converter + error
 * handler), POST /oid4vp/auth-response (real controller, real code issuance), the SSE hand-off and
 * GET /api/login/complete (real workflow + establishment against Testcontainers Postgres). Only VP
 * cryptographic verification is stubbed: the stub reads the REAL cached authorization request and
 * issues a REAL code, so binding hash, PKCE and code invalidation are all genuine.
 *
 * <p>"Browser" and "wallet" are modelled by which cookies each request carries: the wallet POST
 * carries none; the browser's requests carry what the browser received.
 */
@SpringBootTest(properties = {
        "verifier.backend.url=https://localhost",
        "verifier.frontend.portalUrl=https://localhost",
        "spring.security.oauth2.authorizationserver.endpoint.authorization-uri-validation=false"
})
@Testcontainers
@AutoConfigureMockMvc
@ActiveProfiles("test")
@Import(TestClientConfig.class)
class SameDeviceLoginIT {

    private static final String TENANT        = "tenant-a";
    private static final String CLIENT_ID     = "clientA";
    private static final String REDIRECT_URI  = "https://localhost/callback";
    private static final String SSO_COOKIE    = "__Secure-sso-" + TENANT;
    private static final String TX_COOKIE     = "__Host-sso-tx";
    private static final String X_TENANT      = "X-Tenant";
    private static final String RAW_SUB       = "test-holder";
    private static final String CODE_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    private static final String CODE_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    // Payload {"sub":"test-holder"} — Oid4vpController.extractSubFromVpToken() reads it from the token.
    private static final String VP_TOKEN_B64 = Base64.getEncoder().encodeToString(
            "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ0ZXN0LWhvbGRlciJ9.fakesig".getBytes(StandardCharsets.UTF_8));

    @Container
    static PostgreSQLContainer<?> postgres =
            new PostgreSQLContainer<>("postgres:16-alpine")
                    .withDatabaseName("vcverifier")
                    .withUsername("test")
                    .withPassword("test");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url",      postgres::getJdbcUrl);
        registry.add("spring.datasource.username", postgres::getUsername);
        registry.add("spring.datasource.password", postgres::getPassword);
        registry.add("spring.flyway.url",          postgres::getJdbcUrl);
        registry.add("spring.flyway.user",         postgres::getUsername);
        registry.add("spring.flyway.password",     postgres::getPassword);
    }

    /** Code issued per login state by the VP stub — what an attacker would try to redeem. */
    private final Map<String, String> issuedCodes = new ConcurrentHashMap<>();

    private static Cookie bindingCookie() {
        return CrossDeviceLoginTestSupport.bindingCookie();
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private JdbcTemplate jdbcTemplate;
    @Autowired private CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    @Autowired private CacheStore<AuthorizationCodeData> cacheStoreForAuthorizationCodeData;
    @Autowired private OAuth2AuthorizationService oAuth2AuthorizationService;

    @MockitoBean private TenantSsoConfigPort tenantSsoConfigPort;
    @MockitoBean private SsoAuditPort auditPort;
    @MockitoBean private SsoCatalogRepositoryPort ssoCatalogRepositoryPort;
    @MockitoBean private ClientLoaderConfig clientLoaderConfig;
    @MockitoBean private RegisteredClientRepository registeredClientRepository;
    @MockitoBean private DcqlProfileResolver dcqlProfileResolver;
    @MockitoBean private CustomErrorResponseHandler customErrorResponseHandler;
    @MockitoBean private ClientRegistryProvider clientRegistryProvider;
    @MockitoSpyBean private SseEmitterStore sseEmitterStore;
    @MockitoSpyBean private AuthorizationResponseProcessorService authorizationResponseProcessorService;

    @BeforeEach
    void setUp() {
        when(dcqlProfileResolver.requestsAttestation(any())).thenReturn(true);
        jdbcTemplate.execute("DELETE FROM sso_session");
        reset(auditPort);
        clearInvocations(sseEmitterStore);

        when(tenantSsoConfigPort.getByTenant(anyString())).thenReturn(Optional.of(config(true)));
        when(tenantSsoConfigPort.resolveTtl(anyString())).thenReturn(SsoSessionTtl.systemDefault());
        when(tenantSsoConfigPort.resolveEligibleClients(anyString()))
                .thenReturn(TenantSsoCatalog.of(Set.of(SsoEligibleClient.of(CLIENT_ID))));
        when(dcqlProfileResolver.resolve(anyString())).thenReturn(new DcqlQuery(List.of()));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(buildClient());

        // Only VP crypto is stubbed. The answer consumes the REAL cached authorization request (as
        // the real implementation does) and issues a REAL code through the real issuance path.
        JsonNode credentialJson = new ObjectMapper().createObjectNode()
                .put("sub", RAW_SUB)
                .put("vc_type", "LEARCredentialEmployee");
        doAnswer(invocation -> {
            String state = invocation.getArgument(0);
            OAuth2AuthorizationRequest cached = cacheStoreForOAuth2AuthorizationRequest.get(state);
            if (cached == null) {
                throw new java.util.NoSuchElementException("No pending login for this state");
            }
            cacheStoreForOAuth2AuthorizationRequest.delete(state);
            var addl = cached.getAdditionalParameters();
            String redirectUrl = authorizationResponseProcessorService.issueCodeForReusedSession(
                    cached.getClientId(), cached.getRedirectUri(), cached.getScopes(), state,
                    (String) addl.get(PkceParameterNames.CODE_CHALLENGE),
                    (String) addl.get(PkceParameterNames.CODE_CHALLENGE_METHOD),
                    null, CrossDeviceLoginTestSupport.credentialAuthentication(credentialJson), cached.getAuthorizationUri(), "correlation-1");
            String code = codeFrom(redirectUrl);
            issuedCodes.put(state, code);
            return new AuthResponseResult(CrossDeviceLoginTestSupport.credentialAuthentication(credentialJson), redirectUrl, cached.getRedirectUri(), state,
                    cached.getClientId(), code, (String) addl.get(BROWSER_BINDING_HASH), cached.getAuthorizationUri());
        }).when(authorizationResponseProcessorService).handleAuthResponse(anyString(), anyString(), any());
    }

    // =========================================================
    // Same-device success
    // =========================================================

    @Test
    void sameDevice_walletGetsJsonRedirectUri_browserFollowsItAndGetsCodeAndSso() throws Exception {
        // Given: the browser starts the login and asks for the same-device request
        String state = "sd-ok-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String authRequest = sameDeviceRequest(state, tx);
        String requestJwt = fetchRequestObject(authRequest);
        String aliasState = claim(requestJwt, "state");

        // Then: the request is the same login (same nonce) under its own random state
        assertThat(aliasState).isNotEqualTo(state).matches("[A-Za-z0-9_-]{22}");
        assertThat(claim(requestJwt, "nonce"))
                .isEqualTo(cacheStoreForOAuth2AuthorizationRequest.get(state).getAdditionalParameters().get(VP_NONCE));
        assertThat(claim(requestJwt, "response_mode")).isEqualTo("direct_post");

        // When: the wallet posts the VP to the response endpoint
        MvcResult wallet = walletPost(aliasState).andExpect(status().isOk())
                .andExpect(header().string("Content-Type", containsString("application/json")))
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andReturn();

        // Then: JSON redirect_uri to the Verifier host, with a fresh 256-bit response_code and no auth code
        String redirectUri = new ObjectMapper().readTree(wallet.getResponse().getContentAsString())
                .get("redirect_uri").asText();
        assertThat(redirectUri).startsWith("https://localhost/api/login/complete?response_code=")
                .doesNotContain("code=it-").doesNotContain(issuedCodes.get(state));
        assertThat(responseCodeOf(redirectUri)).matches("[A-Za-z0-9_-]{43}");
        // ... no SSE with the code, the login tab is not relied upon
        verify(sseEmitterStore, never()).send(eq(state), anyString());
        verify(sseEmitterStore, never()).send(eq(aliasState), anyString());
        // ... the wallet's device gets no cookie
        assertThat(wallet.getResponse().getHeaders("Set-Cookie")).isEmpty();

        // When: the wallet opens redirect_uri in the browser that started the login (it has the cookie)
        MvcResult close = browserFollow(redirectUri, tx)
                // Then: 302 to the RP with the authorization code and the SSO session in that browser
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith(REDIRECT_URI + "?code=")))
                .andExpect(header().string("Location", containsString("state=" + state)))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(cookie().exists(SSO_COOKIE))
                .andReturn();
        String code = codeFrom(close.getResponse().getHeader("Location"));
        assertThat(cacheStoreForAuthorizationCodeData.getIfPresent(code)).isNotNull();
        assertThat(oAuth2AuthorizationService.findByToken(code, new OAuth2TokenType(OAuth2ParameterNames.CODE)))
                .isNotNull();
    }

    @Test
    void sameDeviceRequest_withoutTheBindingCookie_isForbiddenAndCreatesNothing() throws Exception {
        String state = "sd-nocookie-" + UUID.randomUUID();
        authorizeInBrowser(state);

        mockMvc.perform(post("/api/login/wallet/same-device").header("X-Forwarded-Proto", "https")
                        .header(X_TENANT, TENANT).param("state", state))
                .andExpect(status().isForbidden());
        mockMvc.perform(post("/api/login/wallet/same-device").header("X-Forwarded-Proto", "https")
                        .header(X_TENANT, TENANT).param("state", state)
                        .cookie(new Cookie(TX_COOKIE, "attackerBrowserValueXXXXXXXXXXXXXXXXXXXXXXX")))
                .andExpect(status().isForbidden());
    }

    // =========================================================
    // Response code: single use, bound to the browser and to its own transaction
    // =========================================================

    @Test
    void sameDevice_reusedResponseCode_isRejected() throws Exception {
        String state = "sd-reuse-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String redirectUri = sameDeviceRedirectUri(state, tx);
        browserFollow(redirectUri, tx).andExpect(status().is3xxRedirection());

        browserFollow(redirectUri, tx)
                .andExpect(status().isBadRequest())
                .andExpect(header().doesNotExist("Location"));
    }

    @Test
    void sameDevice_unknownOrExpiredResponseCode_isRejected() throws Exception {
        // An expired code is indistinguishable from an unknown one: the pending login is gone from its store
        // (TTL expiry is covered by SsoLoginCompletionWorkflowTest.complete_expiredHandle_isUnknown).
        mockMvc.perform(get("/api/login/complete").header("X-Forwarded-Proto", "https").header(X_TENANT, TENANT)
                        .param("response_code", "never-issued").cookie(bindingCookie()))
                .andExpect(status().isBadRequest())
                .andExpect(header().doesNotExist("Location"));
    }

    @Test
    void sameDevice_missingBindingCookie_isRejectedWithoutSessionAndTheCodeIsRevoked() throws Exception {
        // Given: the response_code leaks to another browser (no cookie): this is the session fixation of 14.2
        String state = "sd-nocookie-close-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String redirectUri = sameDeviceRedirectUri(state, tx);
        String issuedCode = issuedCodes.get(state);

        browserFollow(redirectUri, null)
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith(REDIRECT_URI + "?error=access_denied")))
                .andExpect(header().string("Location", not(containsString("code="))))
                .andExpect(cookie().doesNotExist(SSO_COOKIE));
        assertThat(cacheStoreForAuthorizationCodeData.getIfPresent(issuedCode)).isNull();
        assertThat(oAuth2AuthorizationService.findByToken(issuedCode, new OAuth2TokenType(OAuth2ParameterNames.CODE)))
                .isNull();
        // ... and it cannot be redeemed, even with the right PKCE verifier
        mockMvc.perform(post("/oidc/token")
                        .header("X-Forwarded-Proto", "https")
                        .header(X_TENANT, TENANT)
                        .param("grant_type", "authorization_code")
                        .param("code", issuedCode)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("client_id", CLIENT_ID)
                        .param("code_verifier", CODE_VERIFIER))
                .andExpect(result -> assertThat(result.getResponse().getStatus()).isNotEqualTo(200));
        assertThat(jdbcTemplate.queryForObject("SELECT COUNT(*) FROM sso_session WHERE tenant = ?",
                Integer.class, TENANT)).isZero();
        verify(auditPort, atLeastOnce()).publish(argThat((SsoAuditEvent e) ->
                e.getEventType() == SsoAuditEvent.EventType.SSO_ESTABLISH_FAILED
                        && "browser_binding_missing".equals(e.getReason())));
        // ... and the legitimate browser cannot retry it either: the code is burnt
        browserFollow(redirectUri, tx).andExpect(status().isBadRequest());
    }

    @Test
    void sameDevice_responseCodeOfAnotherTransaction_isRejected() throws Exception {
        // Given: two logins in two browsers; browser B's cookie is a different value
        String stateA = "sd-A-" + UUID.randomUUID();
        String stateB = "sd-B-" + UUID.randomUUID();
        Cookie txA = authorizeInBrowser(stateA);
        Cookie txB = new Cookie(TX_COOKIE, "otherBrowserValueXXXXXXXXXXXXXXXXXXXXXXXXXX");
        mockMvc.perform(authorizeRequest(stateB).cookie(txB)).andExpect(status().is3xxRedirection());
        String redirectUriA = sameDeviceRedirectUri(stateA, txA);

        // When: A's response_code is presented from B's browser
        browserFollow(redirectUriA, txB)
                // Then: rejected, no code, no session
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith(REDIRECT_URI + "?error=access_denied")))
                .andExpect(cookie().doesNotExist(SSO_COOKIE));
        verify(auditPort, atLeastOnce()).publish(argThat((SsoAuditEvent e) ->
                "browser_binding_mismatch".equals(e.getReason())));
    }

    // =========================================================
    // Cross-device (QR) stays as it was
    // =========================================================

    @Test
    void crossDevice_walletPostOfTheQrRequest_answersEmptyOkAndNotifiesTheLoginTabOverSse() throws Exception {
        String state = "sd-qr-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);

        MvcResult wallet = walletPost(state).andExpect(status().isOk()).andReturn();

        assertThat(wallet.getResponse().getContentAsString()).isEmpty();
        assertThat(wallet.getResponse().getContentType()).isNull();
        String closeUrl = sseUrlFor(state);
        assertThat(closeUrl).contains("/api/login/complete?h=").doesNotContain("response_code");
        browserFollow(closeUrl, tx).andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", startsWith(REDIRECT_URI + "?code=")));
    }

    // =========================================================
    // Both requests belong to one login: the first answered wins
    // =========================================================

    @Test
    void firstAnsweredWins_qrAnsweredFirst_sameDeviceRequestStopsWorking() throws Exception {
        String state = "sd-qrfirst-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String aliasState = claim(fetchRequestObject(sameDeviceRequest(state, tx)), "state");

        walletPost(state).andExpect(status().isOk());

        walletPost(aliasState).andExpect(status().isNotFound());
    }

    @Test
    void firstAnsweredWins_sameDeviceAnsweredFirst_qrRequestStopsWorkingAndAliasIsSingleUse() throws Exception {
        String state = "sd-sdfirst-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String aliasState = claim(fetchRequestObject(sameDeviceRequest(state, tx)), "state");

        walletPost(aliasState).andExpect(status().isOk());

        walletPost(state).andExpect(status().isNotFound());
        // the alias was consumed with the login: replaying it is a plain, unknown cross-device state
        walletPost(aliasState).andExpect(status().isNotFound());
    }

    // =========================================================
    // Wallet error response on a same-device request
    // =========================================================

    @Test
    void sameDeviceWalletError_redirectUriTakesTheBrowserBackToTheRpWithTheOAuthError() throws Exception {
        String state = "sd-err-" + UUID.randomUUID();
        Cookie tx = authorizeInBrowser(state);
        String aliasState = claim(fetchRequestObject(sameDeviceRequest(state, tx)), "state");
        String cachedIssuer = cacheStoreForOAuth2AuthorizationRequest.get(state).getAuthorizationUri();

        MvcResult wallet = mockMvc.perform(post("/oid4vp/auth-response")
                        .header("X-Forwarded-Proto", "https").header(X_TENANT, TENANT)
                        .param("state", aliasState).param("error", "access_denied")
                        .param("error_description", "user cancelled <b>"))
                .andExpect(status().isOk())
                .andExpect(header().string("Content-Type", containsString("application/json")))
                .andReturn();
        String redirectUri = new ObjectMapper().readTree(wallet.getResponse().getContentAsString())
                .get("redirect_uri").asText();

        assertThat(redirectUri).startsWith("https://localhost/api/login/complete?response_code=");
        browserFollow(redirectUri, tx)
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", REDIRECT_URI + "?error=access_denied"
                        + "&error_description=the+wallet+did+not+complete+the+presentation&state=" + state
                        + "&iss=" + URLEncoder.encode(cachedIssuer, StandardCharsets.UTF_8)))
                .andExpect(cookie().doesNotExist(SSO_COOKIE));
        // the login is over: a late VP for it is not accepted
        assertThat(cacheStoreForOAuth2AuthorizationRequest.getIfPresent(state)).isNull();
        verify(sseEmitterStore, never()).send(eq(state), anyString());
    }

    @Test
    void walletErrorOnTheQrRequest_isStillRejectedAsBefore() throws Exception {
        String state = "sd-qr-err-" + UUID.randomUUID();
        authorizeInBrowser(state);

        mockMvc.perform(post("/oid4vp/auth-response")
                        .header("X-Forwarded-Proto", "https").header(X_TENANT, TENANT)
                        .param("state", state).param("error", "access_denied"))
                .andExpect(status().isBadRequest());
        assertThat(cacheStoreForOAuth2AuthorizationRequest.getIfPresent(state)).isNotNull();
    }

    // =========================================================
    // Helpers
    // =========================================================

    /** What the login page does: POST /api/login/wallet/same-device with the browser's cookie. */
    private String sameDeviceRequest(String state, Cookie tx) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/login/wallet/same-device")
                        .header("X-Forwarded-Proto", "https").header(X_TENANT, TENANT)
                        .param("state", state).cookie(tx))
                .andExpect(status().isOk())
                .andReturn();
        JsonNode body = new ObjectMapper().readTree(result.getResponse().getContentAsString());
        assertThat(body.get("expires_in").asLong()).isPositive();
        String authRequest = body.get("authRequest").asText();
        assertThat(authRequest).startsWith("openid4vp://?client_id=");
        return authRequest;
    }

    /** What the wallet does with the openid4vp:// URL: fetch the request object from request_uri. */
    private String fetchRequestObject(String openid4vpUrl) throws Exception {
        String requestUri = UriComponentsBuilder.fromUriString(openid4vpUrl.replace("openid4vp://", "https://wallet.invalid/"))
                .build().getQueryParams().getFirst("request_uri");
        String path = URI.create(java.net.URLDecoder.decode(requestUri, StandardCharsets.UTF_8)).getPath();
        return mockMvc.perform(get(path).header("X-Forwarded-Proto", "https").header(X_TENANT, TENANT))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
    }

    private static String claim(String jwt, String name) throws Exception {
        JsonNode payload = new ObjectMapper().readTree(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]));
        return payload.get(name).asText();
    }

    /** Full same-device round trip up to the wallet's redirect_uri. */
    private String sameDeviceRedirectUri(String state, Cookie tx) throws Exception {
        String aliasState = claim(fetchRequestObject(sameDeviceRequest(state, tx)), "state");
        MvcResult wallet = walletPost(aliasState).andExpect(status().isOk()).andReturn();
        return new ObjectMapper().readTree(wallet.getResponse().getContentAsString()).get("redirect_uri").asText();
    }

    private org.springframework.test.web.servlet.ResultActions walletPost(String state) throws Exception {
        return mockMvc.perform(post("/oid4vp/auth-response")
                .header("X-Forwarded-Proto", "https")
                .header(X_TENANT, TENANT)
                .param("state", state)
                .param("vp_token", VP_TOKEN_B64));
    }

    /** The browser follows a URL the Verifier gave out (SSE close URL or same-device redirect_uri). */
    private org.springframework.test.web.servlet.ResultActions browserFollow(String url, Cookie txCookie)
            throws Exception {
        UriComponents target = UriComponentsBuilder.fromUriString(url).build();
        var request = get(target.getPath())
                .header("X-Forwarded-Proto", "https")
                .header(X_TENANT, TENANT);
        target.getQueryParams().forEach((name, values) -> request.param(name, values.toArray(String[]::new)));
        if (txCookie != null) {
            request.cookie(txCookie);
        }
        return mockMvc.perform(request);
    }

    private static String responseCodeOf(String redirectUri) {
        return UriComponentsBuilder.fromUriString(redirectUri).build().getQueryParams().getFirst("response_code");
    }

    private String sseUrlFor(String state) {
        ArgumentCaptor<String> url = ArgumentCaptor.forClass(String.class);
        verify(sseEmitterStore).send(eq(state), url.capture());
        return url.getValue();
    }

    private Cookie authorizeInBrowser(String state) throws Exception {
        MvcResult result = mockMvc.perform(authorizeRequest(state))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", containsString("/login?")))
                .andReturn();
        Cookie tx = result.getResponse().getCookie(TX_COOKIE);
        assertThat(tx).as("login-page redirect of an SSO tenant must bind the browser").isNotNull();
        assertThat(tx.isHttpOnly()).isTrue();
        assertThat(tx.getSecure()).isTrue();
        assertThat(tx.getPath()).isEqualTo("/");
        assertThat(tx.getDomain()).isNull();
        assertThat(tx.getMaxAge()).isEqualTo(600);
        return tx;
    }

    private org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder authorizeRequest(String state) {
        return get("/oidc/authorize")
                .header("X-Forwarded-Proto", "https")
                .header(X_TENANT, TENANT)
                .param("response_type", "code")
                .param("client_id", CLIENT_ID)
                .param("scope", "openid")
                .param("state", state)
                .param("redirect_uri", REDIRECT_URI)
                .param("code_challenge", CODE_CHALLENGE)
                .param("code_challenge_method", "S256");
    }




    private static String codeFrom(String location) {
        return UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
    }

    private TenantSsoConfig config(boolean ssoEnabled) {
        return new TenantSsoConfig(TENANT, "", ssoEnabled,
                new TenantSsoConfig.SsoTtlConfig(Duration.ofHours(1), Duration.ofMinutes(10)),
                List.of(EligibleClientConfig.of(CLIENT_ID)));
    }

    private RegisteredClient buildClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(CLIENT_ID)
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri(REDIRECT_URI)
                .scope(OidcScopes.OPENID)
                .build();
    }
}
