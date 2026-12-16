package es.in2.vcverifier.oauth2.infrastructure.filter;

import es.in2.vcverifier.oauth2.infrastructure.config.IdTokenUserInfoMapper;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomAuthenticationProvider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.config.VerifierTenantDomainFilter;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.shared.domain.model.CertificateAuthentication;
import es.in2.vcverifier.shared.domain.model.CertificateIdentity;
import es.in2.vcverifier.shared.domain.model.CredentialAuthentication;
import es.in2.vcverifier.oauth2.application.workflow.TokenGenerationWorkflow;
import es.in2.vcverifier.oauth2.domain.model.AuthenticatedSystem;
import es.in2.vcverifier.oauth2.domain.model.OAuth2M2MAuditEvent;
import es.in2.vcverifier.oauth2.domain.model.RefreshTokenDataCache;
import es.in2.vcverifier.oauth2.domain.port.OAuth2M2MAuditPort;
import es.in2.vcverifier.shared.domain.model.SessionOrigin;
import es.in2.vcverifier.shared.domain.model.audit.AuditResult;
import es.in2.vcverifier.shared.domain.port.RecordingAuditTrail;
import es.in2.vcverifier.verifier.domain.model.audit.AuditedPerson;
import es.in2.vcverifier.verifier.domain.model.audit.IamSessionAudit;
import es.in2.vcverifier.verifier.domain.port.AuthenticationAuditPort;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.oidc.authentication.OidcUserInfoAuthenticationToken;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.server.authorization.InMemoryOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.*;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.security.Principal;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static es.in2.vcverifier.shared.domain.util.Constants.AUDIT_CORRELATION_ID;
import static es.in2.vcverifier.shared.domain.util.Constants.AUTHENTICATION_RESULT;
import static es.in2.vcverifier.shared.domain.util.Constants.SESSION_ORIGIN;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_SETTING_TENANT;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class CustomAuthenticationProviderTest {

    private final RecordingAuditTrail auditTrail = new RecordingAuditTrail();

    private CustomAuthenticationProvider provider;

    @Mock
    private BackendConfig backendConfig;

    @Mock
    private CacheStore<RefreshTokenDataCache> cacheStoreForRefreshTokenData;

    @Mock
    private TokenGenerationWorkflow tokenGenerationWorkflow;

    @Mock
    private es.in2.vcverifier.verifier.domain.service.SchemaProfileRegistry schemaProfileRegistry;

    @Mock
    private OAuth2M2MAuditPort oAuth2M2MAuditPort;
    @Mock
    private AuthenticationAuditPort authenticationAuditPort;

    private final ObjectMapper objectMapper = new ObjectMapper();
    private final es.in2.vcverifier.oauth2.domain.port.TenantPowerDomainPort tenantPowerDomainPort =
            new es.in2.vcverifier.oauth2.infrastructure.adapter.TenantPowerDomainPropertiesAdapter(
                    new es.in2.vcverifier.shared.config.properties.TenantPowerDomainsProperties(
                            java.util.List.of("dome-dev2=DOME")));
    private RegisteredClientRepository registeredClientRepository;
    private OAuth2AuthorizationService oAuth2AuthorizationService;

    @BeforeEach
    void setUp() {
        RegisteredClient registeredClient = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("test-client")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("https://example.com/callback")
                .scope("openid")
                .clientSettings(ClientSettings.builder().requireProofKey(false).build())
                .build();

        registeredClientRepository = new InMemoryRegisteredClientRepository(registeredClient);
        oAuth2AuthorizationService = new InMemoryOAuth2AuthorizationService();

        provider = new CustomAuthenticationProvider(
                registeredClientRepository,
                backendConfig,
                objectMapper,
                cacheStoreForRefreshTokenData,
                oAuth2AuthorizationService,
                tokenGenerationWorkflow,
                schemaProfileRegistry,
                oAuth2M2MAuditPort,
                authenticationAuditPort,
                auditTrail,
                tenantPowerDomainPort
        );
    }

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
    }

    private void setCurrentRequestTenant(String tenant) {
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getAttribute(VerifierTenantDomainFilter.TENANT_ATTRIBUTE)).thenReturn(tenant);
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));
    }

    @Test
    void authenticate_validAuthorizationCodeGrant_withEmployeeCredential_success() {
        JsonNode vcJson = buildEmployeeCredentialV1();

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                "signed-id-jwt", Map.of("sub", "did:key:zDnaeTest123"), "openid learcredential", "did:key:zDnaeTest123", Instant.now());
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResult);
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        CredentialAuthentication authentication = new CredentialAuthentication(vcJson, null, Instant.now());
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, authentication);
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");
        additionalParams.put(OAuth2ParameterNames.SCOPE, "openid");

        storeAuthorizationCode("test-code");

        OAuth2AuthorizationCodeAuthenticationToken authToken = new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code", mock(Authentication.class), "https://example.com/callback", additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(eq(vcJson), eq("https://rp.example.com"), anyMap(), eq(true), any());
        ArgumentCaptor<RefreshTokenDataCache> refreshTokenData = ArgumentCaptor.forClass(RefreshTokenDataCache.class);
        verify(cacheStoreForRefreshTokenData).add(anyString(), refreshTokenData.capture());
        assertSame(authentication, refreshTokenData.getValue().authentication());

        // EUDISTACK-551 regression guard: Spring AS's RP-Initiated Logout resolves the
        // id_token_hint via OAuth2AuthorizationService#findByToken(..., ID_TOKEN_TOKEN_TYPE).
        // Without registering the id_token here, every logout attempt fails with invalid_token.
        OAuth2Authorization foundAuthorization = oAuth2AuthorizationService.findByToken(
                "signed-id-jwt", new OAuth2TokenType(OidcParameterNames.ID_TOKEN));
        assertNotNull(foundAuthorization, "id_token must be registered in OAuth2AuthorizationService so RP-Initiated Logout can resolve id_token_hint");
    }

    @Test
    void authenticate_validClientCredentialsGrant_withMachineCredential_success() {
        JsonNode vcJson = buildMachineCredentialV1();

        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), any()))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(any(JsonNode.class), eq("https://verifier.example.com"), anyMap(), eq(false), any());
    }

    @Test
    void authenticate_missingVcParameter_throwsException() {
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authToken));
    }

    @Test
    void authenticate_missingAudienceForEmployee_throwsException() {
        JsonNode vcJson = buildEmployeeCredentialV1();

        when(tokenGenerationWorkflow.extractCredentialType(any(JsonNode.class))).thenReturn("learcredential.employee.w3c.4");
        // Employee profile has no client_credentials grant
        es.in2.vcverifier.verifier.domain.model.validation.SchemaProfile employeeProfile = new es.in2.vcverifier.verifier.domain.model.validation.SchemaProfile(
                "learcredential.employee.w3c.4", null, null, null, java.util.Set.of("authorization_code"), false, null, null);
        when(schemaProfileRegistry.findByConfigId("learcredential.employee.w3c.4")).thenReturn(java.util.Optional.of(employeeProfile));

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, new CredentialAuthentication(vcJson, null, Instant.now()));

        storeAuthorizationCode("test-code-no-aud");

        OAuth2AuthorizationCodeAuthenticationToken authToken = new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code-no-aud", mock(Authentication.class), "https://example.com/callback", additionalParams);

        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authToken));
    }

    @Test
    void authenticate_validRefreshTokenGrant_withCredentialSuppliedByConverter_success() {
        // Mirrors what CustomTokenRequestConverter.handleRefreshTokenGrant actually hands this
        // provider: the cache lookup/deletion already happened upstream, the authentication is already populated.
        JsonNode vcJson = buildEmployeeCredentialV1();

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt-2", Instant.now(), Instant.now().plusSeconds(3600),
                "signed-id-jwt-2", Map.of("sub", "did:key:zDnaeTest123"), "openid learcredential", "did:key:zDnaeTest123", Instant.now());
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResult);
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        CredentialAuthentication authentication =
                new CredentialAuthentication(vcJson, null, Instant.ofEpochSecond(1_700_000_000L));
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, authentication);
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");

        OAuth2RefreshTokenAuthenticationToken authToken = new OAuth2RefreshTokenAuthenticationToken(
                "opaque-refresh-token", mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(eq(vcJson), eq("https://rp.example.com"), anyMap(), eq(true), any());
        ArgumentCaptor<RefreshTokenDataCache> refreshTokenData = ArgumentCaptor.forClass(RefreshTokenDataCache.class);
        verify(cacheStoreForRefreshTokenData).add(anyString(), refreshTokenData.capture());
        assertSame(authentication, refreshTokenData.getValue().authentication());
    }

    @Test
    void authenticate_authorizationCodeGrant_withCertificate_issuesTokensWithoutCredential() {
        CertificateAuthentication authentication = new CertificateAuthentication("b2f1c3",
                new CertificateIdentity("JOSE ANTONIO", "GARCIA FERNANDEZ", "GARCIA FERNANDEZ JOSE ANTONIO",
                        null, "ES", "12345678Z"),
                "CN=AC FNMT Usuarios", "ab12", Instant.now().plusSeconds(3600), AssuranceLevel.HIGH, List.of("hwk"),
                Instant.now());
        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                "signed-id-jwt", Map.of("sub", "b2f1c3"), "openid profile", "b2f1c3", Instant.now());
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResult);
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, authentication);
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");

        storeAuthorizationCode("test-code-certificate");

        OAuth2AuthorizationCodeAuthenticationToken authToken = new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code-certificate", mock(Authentication.class), "https://example.com/callback", additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(isNull(), eq("https://rp.example.com"), anyMap(), eq(true), any());
        ArgumentCaptor<RefreshTokenDataCache> refreshTokenData = ArgumentCaptor.forClass(RefreshTokenDataCache.class);
        verify(cacheStoreForRefreshTokenData).add(anyString(), refreshTokenData.capture());
        assertSame(authentication, refreshTokenData.getValue().authentication());
    }

    @Test
    void authenticate_certificateCodeExchange_auditsTheSessionWithTheReleasedIdentity() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "b2f1c3", "aud", "test-client", "acr", "high",
                        "personal_administrative_number", "12345678Z", "given_name", "JOSE ANTONIO",
                        "family_name", "GARCIA FERNANDEZ")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        provider.authenticate(certificateCodeExchange("test-code-audit", SessionOrigin.CERTIFICATE));

        IamSessionAudit audit = auditedSession();
        assertEquals(AuditResult.SUCCESS, audit.result());
        assertNull(audit.reason());
        assertEquals("corr-1", audit.correlationId());
        assertEquals("test-client", audit.oidcClientId());
        assertEquals(SessionOrigin.CERTIFICATE, audit.sessionOrigin());
        assertEquals(new AuditedPerson("12345678Z", "JOSE ANTONIO GARCIA FERNANDEZ", null), audit.holder());
        assertEquals(Map.of("personal_administrative_number", "12345678Z", "given_name", "JOSE ANTONIO",
                "family_name", "GARCIA FERNANDEZ"), audit.identityClaims());
    }

    @Test
    void authenticate_reusedSessionCodeExchange_auditsTheSsoReuseOrigin() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "b2f1c3")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        provider.authenticate(certificateCodeExchange("test-code-reuse", SessionOrigin.SSO_REUSE));

        assertEquals(SessionOrigin.SSO_REUSE, auditedSession().sessionOrigin());
    }

    @Test
    void authenticate_codeExchangeWithoutSessionOrigin_takesItFromTheAuthentication() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "b2f1c3")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        provider.authenticate(certificateCodeExchange("test-code-no-origin", null));

        assertEquals(SessionOrigin.CERTIFICATE, auditedSession().sessionOrigin());
    }

    @Test
    void authenticate_tokenIssuanceFails_auditsTokenIssuanceFailedWithTheCertificateHolder() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenThrow(new IllegalStateException("signing unavailable"));
        OAuth2AuthorizationCodeAuthenticationToken exchange =
                certificateCodeExchange("test-code-failure", SessionOrigin.CERTIFICATE);

        assertThrows(IllegalStateException.class, () -> provider.authenticate(exchange));

        IamSessionAudit audit = auditedSession();
        assertEquals(AuditResult.FAILURE, audit.result());
        assertEquals(IamSessionAudit.TOKEN_ISSUANCE_FAILED, audit.reason());
        assertEquals("12345678Z", audit.holder().identifier());
        assertNull(audit.identityClaims());
    }

    @Test
    void authenticate_sessionAuditFails_stillIssuesTheTokens() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "b2f1c3")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);
        doThrow(new IllegalStateException("audit down")).when(authenticationAuditPort).iamSessionEstablished(any());

        Authentication result = provider.authenticate(certificateCodeExchange("test-code-audit-down", SessionOrigin.CERTIFICATE));

        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
    }

    @Test
    void authenticate_refreshTokenGrant_isNotAuditedAsASession() {
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "did:key:zDnaeTest123")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT,
                new CredentialAuthentication(buildEmployeeCredentialV1(), null, Instant.now()));
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");

        provider.authenticate(new OAuth2RefreshTokenAuthenticationToken(
                "opaque-refresh-token", mock(Authentication.class), null, additionalParams));

        verifyNoInteractions(authenticationAuditPort);
        assertTrue(auditTrail.correlationIds().isEmpty());
    }

    @Test
    void authenticate_certificateCodeExchange_runsUnderTheLoginCorrelationId() {
        when(tokenGenerationWorkflow.issueAccessToken(isNull(), anyString(), anyMap(), eq(true), any()))
                .thenReturn(tokenResultWithClaims(Map.of("sub", "b2f1c3")));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        provider.authenticate(certificateCodeExchange("test-code-scope", SessionOrigin.CERTIFICATE));

        assertEquals(List.of("corr-1"), auditTrail.correlationIds());
    }

    @Test
    void authenticate_clientCredentialsGrant_isNotAuditedAsASession() {
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), any()))
                .thenReturn(new TokenGenerationWorkflow.Result("signed-access-jwt", Instant.now(),
                        Instant.now().plusSeconds(3600), null, null, "machine learcredential", "did:key:zDnaeMachine123", null));
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put("vc", objectMapper.convertValue(buildMachineCredentialV1(), Map.class));

        provider.authenticate(new OAuth2ClientCredentialsAuthenticationToken(mock(Authentication.class), null, additionalParams));

        verifyNoInteractions(authenticationAuditPort);
    }

    private OAuth2AuthorizationCodeAuthenticationToken certificateCodeExchange(String code, SessionOrigin origin) {
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, new CertificateAuthentication("b2f1c3",
                new CertificateIdentity("JOSE ANTONIO", "GARCIA FERNANDEZ", "GARCIA FERNANDEZ JOSE ANTONIO",
                        null, "ES", "12345678Z"),
                "CN=AC FNMT Usuarios", "ab12", Instant.now().plusSeconds(3600), AssuranceLevel.HIGH, List.of("hwk"),
                Instant.now()));
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");
        additionalParams.put(AUDIT_CORRELATION_ID, "corr-1");
        if (origin != null) {
            additionalParams.put(SESSION_ORIGIN, origin);
        }
        storeAuthorizationCode(code);
        return new OAuth2AuthorizationCodeAuthenticationToken(
                code, mock(Authentication.class), "https://example.com/callback", additionalParams);
    }

    private static TokenGenerationWorkflow.Result tokenResultWithClaims(Map<String, Object> idTokenClaims) {
        return new TokenGenerationWorkflow.Result("signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                "signed-id-jwt", idTokenClaims, "openid profile", "b2f1c3", Instant.now());
    }

    private IamSessionAudit auditedSession() {
        ArgumentCaptor<IamSessionAudit> audit = ArgumentCaptor.forClass(IamSessionAudit.class);
        verify(authenticationAuditPort).iamSessionEstablished(audit.capture());
        return audit.getValue();
    }

    @Test
    void userinfo_afterTheCodeExchange_returnsTheIdTokenClaimsWithoutProtocolClaims() {
        exchangeCodeForUserInfo("openid profile", Map.of(
                "iss", "https://verifier.example.com", "aud", List.of("test-client"), "nonce", "n-1",
                "auth_time", Instant.now().getEpochSecond(), "sid", "session-1",
                "sub", "b2f1c3", "name", "GARCIA FERNANDEZ JOSE ANTONIO",
                "acr", "http://eidas.europa.eu/LoA/high", "amr", List.of("hwk")));

        OidcUserInfoAuthenticationToken result = (OidcUserInfoAuthenticationToken) userInfoProvider()
                .authenticate(new OidcUserInfoAuthenticationToken(bearer("signed-access-jwt")));

        assertEquals(Map.of("sub", "b2f1c3", "name", "GARCIA FERNANDEZ JOSE ANTONIO",
                        "acr", "http://eidas.europa.eu/LoA/high", "amr", List.of("hwk")),
                result.getUserInfo().getClaims());
    }

    @Test
    void userinfo_withoutOpenidScope_isRejected() {
        exchangeCodeForUserInfo("profile", Map.of("sub", "b2f1c3", "name", "NAME"));

        OidcUserInfoAuthenticationProvider userInfoProvider = userInfoProvider();
        OidcUserInfoAuthenticationToken userInfoRequest = new OidcUserInfoAuthenticationToken(bearer("signed-access-jwt"));

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> userInfoProvider.authenticate(userInfoRequest));
        assertEquals(OAuth2ErrorCodes.INSUFFICIENT_SCOPE, exception.getError().getErrorCode());
    }

    @Test
    void userinfo_withAnUnknownAccessToken_isRejected() {
        exchangeCodeForUserInfo("openid profile", Map.of("sub", "b2f1c3"));

        OidcUserInfoAuthenticationProvider userInfoProvider = userInfoProvider();
        OidcUserInfoAuthenticationToken userInfoRequest = new OidcUserInfoAuthenticationToken(bearer("another-access-jwt"));

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> userInfoProvider.authenticate(userInfoRequest));
        assertEquals(OAuth2ErrorCodes.INVALID_TOKEN, exception.getError().getErrorCode());
    }

    private void exchangeCodeForUserInfo(String scope, Map<String, Object> idTokenClaims) {
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(true), any()))
                .thenReturn(new TokenGenerationWorkflow.Result(
                        "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                        "signed-id-jwt", idTokenClaims, scope, "b2f1c3", Instant.now()));
        when(backendConfig.getRefreshTokenExpirationSeconds()).thenReturn(43200L);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT,
                new CredentialAuthentication(buildEmployeeCredentialV1(), null, Instant.now()));
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "test-client");
        additionalParams.put(OAuth2ParameterNames.SCOPE, scope);

        storeAuthorizationCode("test-code-userinfo");
        provider.authenticate(new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code-userinfo", mock(Authentication.class), "https://example.com/callback", additionalParams));
    }

    private OidcUserInfoAuthenticationProvider userInfoProvider() {
        OidcUserInfoAuthenticationProvider userInfoProvider = new OidcUserInfoAuthenticationProvider(oAuth2AuthorizationService);
        userInfoProvider.setUserInfoMapper(new IdTokenUserInfoMapper());
        return userInfoProvider;
    }

    private static JwtAuthenticationToken bearer(String tokenValue) {
        return new JwtAuthenticationToken(Jwt.withTokenValue(tokenValue)
                .header("alg", "ES256")
                .subject("b2f1c3")
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .build(), List.of());
    }

    @Test
    void authenticate_certificateWithoutAudience_throwsInvalidRequest() {
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(AUTHENTICATION_RESULT, new CertificateAuthentication("b2f1c3",
                new CertificateIdentity(null, null, "NAME", null, "ES", "12345678Z"),
                "issuer", "ab12", Instant.now(), AssuranceLevel.HIGH, List.of("hwk"), Instant.now()));

        storeAuthorizationCode("test-code-certificate-no-aud");

        OAuth2AuthorizationCodeAuthenticationToken authToken = new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code-certificate-no-aud", mock(Authentication.class), "https://example.com/callback", additionalParams);

        OAuth2AuthenticationException exception =
                assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_REQUEST, exception.getError().getErrorCode());
        verifyNoInteractions(tokenGenerationWorkflow);
    }

    @Test
    void authenticate_authorizationCodeGrantWithoutAuthentication_throwsInvalidRequest() {
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put(OAuth2ParameterNames.AUDIENCE, "https://rp.example.com");

        storeAuthorizationCode("test-code-no-authentication");

        OAuth2AuthorizationCodeAuthenticationToken authToken = new OAuth2AuthorizationCodeAuthenticationToken(
                "test-code-no-authentication", mock(Authentication.class), "https://example.com/callback", additionalParams);

        OAuth2AuthenticationException exception =
                assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_REQUEST, exception.getError().getErrorCode());
        verifyNoInteractions(tokenGenerationWorkflow);
    }

    @Test
    void authenticate_unsupportedGrantType_throwsException() {
        Authentication unsupported = mock(Authentication.class);
        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(unsupported));
    }

    @Test
    void supports_correctAuthenticationTypes() {
        assertTrue(provider.supports(OAuth2AuthorizationCodeAuthenticationToken.class));
        assertTrue(provider.supports(OAuth2ClientCredentialsAuthenticationToken.class));
        assertTrue(provider.supports(OAuth2RefreshTokenAuthenticationToken.class));
        assertFalse(provider.supports(Authentication.class));
    }

    @Test
    void authenticate_clientCredentialsGrant_passesTenantFromClientSettings() {
        // Register a client WITH tenant setting
        RegisteredClient clientWithTenant = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("tenant-client")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .redirectUri("https://example.com/callback")
                .scope("openid")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(false)
                        .setting(CLIENT_SETTING_TENANT, "dome")
                        .build())
                .build();

        registeredClientRepository = new InMemoryRegisteredClientRepository(clientWithTenant);
        provider = new CustomAuthenticationProvider(
                registeredClientRepository, backendConfig, objectMapper,
                cacheStoreForRefreshTokenData, oAuth2AuthorizationService, tokenGenerationWorkflow, schemaProfileRegistry,
                oAuth2M2MAuditPort, authenticationAuditPort, auditTrail, tenantPowerDomainPort);

        JsonNode vcJson = buildMachineCredentialV1();
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        // M2M path resolves audience directly from backendConfig; profile fallback not reached

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome")))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "tenant-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        verify(tokenGenerationWorkflow).issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome"));
    }

    @Test
    void authenticate_clientCredentialsGrant_passesNullTenantWhenNotConfigured() {
        // The default setUp() client has no tenant setting
        JsonNode vcJson = buildMachineCredentialV1();
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        // M2M path resolves audience directly from backendConfig; profile fallback not reached

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), isNull()))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        verify(tokenGenerationWorkflow).issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), isNull());
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMatchesRequest_success")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMatchesRequest_success() {
        // Client is NOT pre-registered: repository only knows "test-client" (from setUp())
        setCurrentRequestTenant("dome");

        JsonNode vcJson = buildMachineCredentialWithPowerDomain("dome");
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome")))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome"));

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("unregistered-machine-client", auditEvent.getClientId());
        assertEquals("dome", auditEvent.getTenant());
        assertEquals("ACCEPT", auditEvent.getOutcome());
        assertNull(auditEvent.getReason());
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_multiplePowerDomainsOneMatches_success")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_multiplePowerDomainsOneMatches_success() {
        // A credential can authorize several domains; a match on ANY of them is enough — same
        // pattern as the Issuer's own tenant-domain authorization check (powers.stream().anyMatch(...)).
        setCurrentRequestTenant("dome");

        JsonNode vcJson = buildMachineCredentialWithPowerDomain("kpmg", "dome", "sandbox");
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome")))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_mandatorOrgIdMatchesButNoPowerDomain_throwsInvalidClient")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_mandatorOrgIdMatchesButNoPowerDomain_throwsInvalidClient() {
        // SEC regression: mandator.organizationIdentifier must NEVER be treated as a tenant slug,
        // even when it happens to equal the request tenant by coincidence — only mandate.power[].domain
        // may authorize a tenant. Without mandate.power[] at all, this must reject as not-derivable,
        // before the request tenant is even resolved (no stub needed for it here).
        JsonNode vcJson = buildMachineCredentialWithMandatorOrgIdOnly("dome");

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());
        verify(tokenGenerationWorkflow, never()).issueAccessToken(any(), any(), any(), anyBoolean(), any());
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMatchesRequestCaseInsensitively_success")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMatchesRequestCaseInsensitively_success() {
        // VerifierTenantDomainFilter always normalizes the request tenant to lowercase, but the
        // mandate.power[].domain value in the credential is not under our control and may carry any case.
        setCurrentRequestTenant("dome");

        JsonNode vcJson = buildMachineCredentialWithPowerDomain("DOME");
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");

        TokenGenerationWorkflow.Result tokenResult = new TokenGenerationWorkflow.Result(
                "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                null, null, "machine learcredential", "did:key:zDnaeMachine123", null);
        // Canonicalized to the request-resolved tenant ("dome"), not the credential's original casing.
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome")))
                .thenReturn(tokenResult);

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        Authentication result = provider.authenticate(authToken);

        assertNotNull(result);
        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("dome", auditEvent.getTenant());
        assertEquals("ACCEPT", auditEvent.getOutcome());
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMismatch_throwsInvalidClient")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_tenantMismatch_throwsInvalidClient() {
        // Client is NOT pre-registered: repository only knows "test-client" (from setUp())
        setCurrentRequestTenant("acme");

        JsonNode vcJson = buildMachineCredentialWithPowerDomain("dome");

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());

        verify(tokenGenerationWorkflow, never()).issueAccessToken(any(), any(), any(), anyBoolean(), any());

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("unregistered-machine-client", auditEvent.getClientId());
        assertEquals("dome", auditEvent.getTenant());
        assertEquals("REJECT", auditEvent.getOutcome());
        assertEquals("tenant_mismatch", auditEvent.getReason());
        assertNull(auditEvent.getAuthenticatedSystem());
    }

    private Authentication authenticateUnregisteredMachineWithPowerDomain(String requestTenant, String powerDomain) {
        setCurrentRequestTenant(requestTenant);
        JsonNode vcJson = buildMachineCredentialWithPowerDomain(powerDomain);
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));
        return provider.authenticate(new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams));
    }

    @Test
    @DisplayName("authenticate_unregisteredClientInMappedTenantWithMappedPowerDomain_successKeepsTenantClaim")
    void authenticate_unregisteredClientInMappedTenantWithMappedPowerDomain_successKeepsTenantClaim() {
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome-dev2")))
                .thenReturn(new TokenGenerationWorkflow.Result(
                        "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                        null, null, "machine learcredential", "did:key:zDnaeMachine123", null));

        Authentication result = authenticateUnregisteredMachineWithPowerDomain("dome-dev2", "DOME");

        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
        verify(tokenGenerationWorkflow).issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("dome-dev2"));
    }

    @Test
    void authenticate_unregisteredClientInMappedTenantWithMappedPowerDomain_auditsTheSystemUnderTheTenantName() {
        setCurrentRequestTenant("dome-dev2");

        OAuth2M2MAuditEvent auditEvent = auditOfAcceptedMachine("unregistered-machine-client", "DOME");

        assertEquals("ACCEPT", auditEvent.getOutcome());
        assertEquals("dome-dev2", auditEvent.getTenant());
        assertEquals(new AuthenticatedSystem("unregistered-machine-client", "pedidos.example", "VATES-B12345678",
                "urn:uuid:1", "learcredential.machine.w3c.3"), auditEvent.getAuthenticatedSystem());
    }

    @Test
    void authenticate_unregisteredClientInMappedTenantWithOwnNamePowerDomain_auditsTheRejectionWithoutTheSystem() {
        assertThrows(OAuth2AuthenticationException.class,
                () -> authenticateUnregisteredMachineWithPowerDomain("dome-dev2", "DOME-DEV2"));

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("REJECT", auditEvent.getOutcome());
        assertEquals("tenant_mismatch", auditEvent.getReason());
        assertNull(auditEvent.getAuthenticatedSystem());
    }

    @Test
    @DisplayName("authenticate_unregisteredClientInUnmappedTenantWithOtherPowerDomain_throwsInvalidClient")
    void authenticate_unregisteredClientInUnmappedTenantWithOtherPowerDomain_throwsInvalidClient() {
        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> authenticateUnregisteredMachineWithPowerDomain("acme", "DOME"));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());
    }

    @Test
    @DisplayName("authenticate_unregisteredClientInMappedTenantWithOwnNamePowerDomain_throwsInvalidClient")
    void authenticate_unregisteredClientInMappedTenantWithOwnNamePowerDomain_throwsInvalidClient() {
        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> authenticateUnregisteredMachineWithPowerDomain("dome-dev2", "DOME-DEV2"));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());
        verify(tokenGenerationWorkflow, never()).issueAccessToken(any(), any(), any(), anyBoolean(), any());
    }

    @Test
    @DisplayName("authenticate_unregisteredClientInUnmappedTenant_ownNamePowerDomainStillAccepted")
    void authenticate_unregisteredClientInUnmappedTenant_ownNamePowerDomainStillAccepted() {
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), eq("kpmg")))
                .thenReturn(new TokenGenerationWorkflow.Result(
                        "signed-access-jwt", Instant.now(), Instant.now().plusSeconds(3600),
                        null, null, "machine learcredential", "did:key:zDnaeMachine123", null));

        Authentication result = authenticateUnregisteredMachineWithPowerDomain("kpmg", "kpmg");

        assertInstanceOf(OAuth2AccessTokenAuthenticationToken.class, result);
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_credentialTenantNotDerivable_throwsInvalidClient")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_credentialTenantNotDerivable_throwsInvalidClient() {
        // Client is NOT pre-registered: repository only knows "test-client" (from setUp())
        // Credential has no mandate block at all, so no mandate.power[].domain can be derived.
        // Rejection must happen before the request-tenant is even resolved.
        JsonNode vcJson = buildMachineCredentialV1();

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());

        verify(tokenGenerationWorkflow, never()).issueAccessToken(any(), any(), any(), anyBoolean(), any());

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("unregistered-machine-client", auditEvent.getClientId());
        assertNull(auditEvent.getTenant());
        assertEquals("REJECT", auditEvent.getOutcome());
        assertEquals("tenant_not_derivable", auditEvent.getReason());
        assertNull(auditEvent.getAuthenticatedSystem());
    }

    @Test
    @DisplayName("authenticate_clientCredentialsGrantWithoutPreRegistration_requestTenantUnresolvable_throwsInvalidClient")
    void authenticate_clientCredentialsGrantWithoutPreRegistration_requestTenantUnresolvable_throwsInvalidClient() {
        // AD-2 fail-closed, symmetric case: when VerifierTenantDomainFilter cannot resolve a tenant for the
        // request (e.g. no X-Tenant-Id header and a dotless hostname such as "localhost"),
        // resolveCurrentTenant() returns null. The credential-derived tenant must NOT be trusted
        // unconditionally in that case — it must be rejected, same as an undeterminable credential
        // tenant. No request tenant is set up here on purpose (RequestContextHolder left empty).
        JsonNode vcJson = buildMachineCredentialWithPowerDomain("dome");

        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "unregistered-machine-client");
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        OAuth2AuthenticationException exception = assertThrows(OAuth2AuthenticationException.class,
                () -> provider.authenticate(authToken));
        assertEquals(OAuth2ErrorCodes.INVALID_CLIENT, exception.getError().getErrorCode());

        verify(tokenGenerationWorkflow, never()).issueAccessToken(any(), any(), any(), anyBoolean(), any());

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        OAuth2M2MAuditEvent auditEvent = auditCaptor.getValue();
        assertEquals("unregistered-machine-client", auditEvent.getClientId());
        assertEquals("dome", auditEvent.getTenant());
        assertEquals("REJECT", auditEvent.getOutcome());
        assertEquals("request_tenant_not_derivable", auditEvent.getReason());
        assertNull(auditEvent.getAuthenticatedSystem());
    }

    @Test
    void authenticate_clientCredentialsGrantWithoutPreRegistration_auditsTheSystemOfTheAttestation() {
        setCurrentRequestTenant("dome");

        OAuth2M2MAuditEvent auditEvent = auditOfAcceptedMachine("unregistered-machine-client");

        assertEquals("dome", auditEvent.getTenant());
        assertEquals(new AuthenticatedSystem("unregistered-machine-client", "pedidos.example", "VATES-B12345678",
                "urn:uuid:1", "learcredential.machine.w3c.3"), auditEvent.getAuthenticatedSystem());
    }

    @Test
    void authenticate_clientCredentialsGrantWithPreRegistration_auditsTheSystemOfTheAttestation() {
        OAuth2M2MAuditEvent auditEvent = auditOfAcceptedMachine("test-client");

        assertEquals("ACCEPT", auditEvent.getOutcome());
        assertEquals(new AuthenticatedSystem("test-client", "pedidos.example", "VATES-B12345678",
                "urn:uuid:1", "learcredential.machine.w3c.3"), auditEvent.getAuthenticatedSystem());
    }

    @Test
    void authenticate_clientCredentialsGrantWithPreRegistrationAndNoCredential_auditsNoSuccess() {
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, "test-client");
        OAuth2ClientCredentialsAuthenticationToken authToken = new OAuth2ClientCredentialsAuthenticationToken(
                mock(Authentication.class), null, additionalParams);

        assertThrows(OAuth2AuthenticationException.class, () -> provider.authenticate(authToken));

        verifyNoInteractions(oAuth2M2MAuditPort);
    }

    // --- Helper methods ---

    private OAuth2M2MAuditEvent auditOfAcceptedMachine(String clientId) {
        return auditOfAcceptedMachine(clientId, "dome");
    }

    private OAuth2M2MAuditEvent auditOfAcceptedMachine(String clientId, String powerDomain) {
        ObjectNode vcJson = (ObjectNode) buildMachineCredentialWithPowerDomain(powerDomain);
        vcJson.put("id", "urn:uuid:1");
        ObjectNode mandate = (ObjectNode) vcJson.at("/credentialSubject/mandate");
        mandate.putObject("mandatee").put("domain", "pedidos.example");
        mandate.putObject("mandator").put("organizationIdentifier", "VATES-B12345678");
        when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        when(tokenGenerationWorkflow.extractCredentialType(any(JsonNode.class))).thenReturn("learcredential.machine.w3c.3");
        when(tokenGenerationWorkflow.issueAccessToken(any(JsonNode.class), anyString(), anyMap(), eq(false), any()))
                .thenReturn(new TokenGenerationWorkflow.Result("signed-access-jwt", Instant.now(),
                        Instant.now().plusSeconds(3600), null, null, "machine learcredential", "did:key:zDnaeMachine123", null));
        Map<String, Object> additionalParams = new HashMap<>();
        additionalParams.put(OAuth2ParameterNames.CLIENT_ID, clientId);
        additionalParams.put("vc", objectMapper.convertValue(vcJson, Map.class));

        provider.authenticate(new OAuth2ClientCredentialsAuthenticationToken(mock(Authentication.class), null, additionalParams));

        ArgumentCaptor<OAuth2M2MAuditEvent> auditCaptor = ArgumentCaptor.forClass(OAuth2M2MAuditEvent.class);
        verify(oAuth2M2MAuditPort).publish(auditCaptor.capture());
        return auditCaptor.getValue();
    }

    private void storeAuthorizationCode(String code) {
        RegisteredClient rc = registeredClientRepository.findByClientId("test-client");
        OAuth2Authorization auth = OAuth2Authorization.withRegisteredClient(rc)
                .id(UUID.randomUUID().toString())
                .principalName("test-client")
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode(
                        code, Instant.now(), Instant.now().plusSeconds(300)))
                .attribute(OAuth2ParameterNames.CLIENT_ID, "test-client")
                .attribute(Principal.class.getName(), mock(Authentication.class))
                .build();
        oAuth2AuthorizationService.save(auth);
    }

    private JsonNode buildEmployeeCredentialV1() {
        ObjectNode vc = JsonNodeFactory.instance.objectNode();
        ArrayNode type = vc.putArray("type");
        type.add("VerifiableCredential");
        type.add("learcredential.employee.w3c.4");
        ObjectNode cs = vc.putObject("credentialSubject");
        cs.put("id", "did:key:zDnaeTest123");
        return vc;
    }

    private JsonNode buildMachineCredentialV1() {
        ObjectNode vc = JsonNodeFactory.instance.objectNode();
        ArrayNode type = vc.putArray("type");
        type.add("VerifiableCredential");
        type.add("learcredential.machine.w3c.3");
        ObjectNode cs = vc.putObject("credentialSubject");
        cs.put("id", "did:key:zDnaeMachine123");
        return vc;
    }

    /**
     * Builds a machine credential whose mandate.power[] authorizes the given domain(s) — this is
     * the field CustomAuthenticationProvider derives the tenant from. mandator.organizationIdentifier
     * is deliberately NOT set here: it is the mandator's own real business identifier, never a
     * tenant slug, and must play no role in tenant derivation (see extractPowerDomainsFromCredential).
     */
    private JsonNode buildMachineCredentialWithPowerDomain(String... powerDomains) {
        ObjectNode vc = (ObjectNode) buildMachineCredentialV1();
        ObjectNode cs = (ObjectNode) vc.get("credentialSubject");
        ObjectNode mandate = cs.putObject("mandate");
        ArrayNode power = mandate.putArray("power");
        for (String domain : powerDomains) {
            ObjectNode powerEntry = power.addObject();
            powerEntry.put("type", "domain");
            powerEntry.put("domain", domain);
            powerEntry.put("function", "Onboarding");
            powerEntry.putArray("action").add("Execute");
        }
        return vc;
    }

    /**
     * Builds a machine credential that only carries mandator.organizationIdentifier (no
     * mandate.power[] at all) — used to lock in that this field is never read as a tenant.
     */
    private JsonNode buildMachineCredentialWithMandatorOrgIdOnly(String organizationIdentifier) {
        ObjectNode vc = (ObjectNode) buildMachineCredentialV1();
        ObjectNode cs = (ObjectNode) vc.get("credentialSubject");
        ObjectNode mandate = cs.putObject("mandate");
        ObjectNode mandator = mandate.putObject("mandator");
        mandator.put("organizationIdentifier", organizationIdentifier);
        return vc;
    }
}
