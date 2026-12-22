package es.in2.vcverifier.oauth2.infrastructure.filter;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.nimbusds.jose.Payload;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
import es.in2.vcverifier.shared.crypto.JWTService;
import es.in2.vcverifier.verifier.application.workflow.AuthorizationRequestBuildWorkflow;
import es.in2.vcverifier.sso.infrastructure.web.SsoBrowserBindingCookie;
import es.in2.vcverifier.oauth2.application.workflow.WalletLoginWorkflow;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import es.in2.vcverifier.verifier.domain.port.TenantLoginMethodsPort;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import jakarta.servlet.http.HttpServletRequest;
import es.in2.vcverifier.shared.domain.port.RecordingAuditTrail;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2AuthorizationCodeRequestAuthenticationException;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.PublicKey;
import es.in2.vcverifier.shared.domain.model.LoginMethod;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static es.in2.vcverifier.shared.domain.util.Constants.AUDIT_CORRELATION_ID;
import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_SETTING_LOGIN_PAGE_URI;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;
import static es.in2.vcverifier.shared.domain.util.Constants.REQUEST_URI;
import static es.in2.vcverifier.shared.domain.util.Constants.STATE_MAX_LENGTH;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;
import static org.springframework.security.oauth2.core.oidc.IdTokenClaimNames.NONCE;

@ExtendWith(MockitoExtension.class)
class CustomAuthorizationRequestConverterTest {

    private final RecordingAuditTrail auditTrail = new RecordingAuditTrail();

    @Mock
    private DIDService didService;

    @Mock
    private JWTService jwtService;

    @Mock
    private CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;

    @Mock
    private BackendConfig backendConfig;

    @Mock
    private RegisteredClientRepository registeredClientRepository;

    @Mock
    private HttpClient httpClient;

    @Mock
    private AuthorizationRequestBuildWorkflow authorizationRequestBuildWorkflow;

    @Mock
    private SafeUrlValidator safeUrlValidator;

    @Mock
    private ReuseSsoSessionWorkflow reuseSsoSessionWorkflow;

    @Mock
    private SsoBrowserBindingCookie ssoBrowserBindingCookie;

    @Mock
    private TenantLoginMethodsPort tenantLoginMethodsPort;

    @Mock
    private DcqlProfileResolver dcqlProfileResolver;

    private boolean isNonceRequiredOnFapiProfile = true;
    private long loginSelectionTimeoutSeconds = 600L;

    private CustomAuthorizationRequestConverter converter;

    @BeforeEach
    void setUp() {
        lenient().when(dcqlProfileResolver.requestsAttestation(any())).thenReturn(true);
        converter = new CustomAuthorizationRequestConverter(
                didService,
                jwtService,
                cacheStoreForOAuth2AuthorizationRequest,
                backendConfig,
                registeredClientRepository,
                isNonceRequiredOnFapiProfile,
                loginSelectionTimeoutSeconds,
                httpClient,
                authorizationRequestBuildWorkflow,
                safeUrlValidator,
                reuseSsoSessionWorkflow,
                ssoBrowserBindingCookie,
                tenantLoginMethodsPort,
                dcqlProfileResolver,
                new WalletLoginWorkflow(authorizationRequestBuildWorkflow, backendConfig),
                auditTrail
        );
        lenient().when(backendConfig.getLoginTimeoutSeconds()).thenReturn(120L);
        lenient().when(tenantLoginMethodsPort.activeLoginMethods(any())).thenReturn(Set.of(LoginMethod.WALLET));
    }

    @Test
    void convert_validStandardRequest_shouldThrowRedirectionException() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");
        Set<String> redirectUris = Set.of(redirectUri);
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.addAll(redirectUris))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        // Mock the workflow to return a result
        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://?client_id=key-id&request_uri=https%3A%2F%2Fauth.server.com", "nonce-123");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        // Act & Assert
        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("required_external_user_authentication", error.getErrorCode());

        String redirectUrl = error.getUri();
        assertNotNull(redirectUrl);
        // Context-path comes from HttpServletRequest.getContextPath() dynamically.
        // This test does not stub it, so the redirect targets the root-level "/login".
        assertTrue(redirectUrl.contains("/login?"));
        assertTrue(redirectUrl.contains("authRequest="));
        assertTrue(redirectUrl.contains("state="));
        assertFalse(redirectUrl.contains("homeUri="), "Redirect should not contain homeUri param — the login logo is no longer clickable");
    }

    @Test
    void convert_standardRequestWithAccessProfile_shouldForwardItToTheWorkflow() {
        // Arrange
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state&access_profile=issuer_access");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn("test-nonce");
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter("access_profile")).thenReturn("issuer_access");

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");
        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://?client_id=key-id&request_uri=https%3A%2F%2Fauth.server.com", "nonce-123");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, "issuer_access"))
                .thenReturn(workflowResult);

        // Act
        assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

        // Assert
        verify(authorizationRequestBuildWorkflow).buildAuthorizationRequest(registeredClient, scope, state, "issuer_access");
    }

    @Test
    void convert_fapiRequestWithMismatchedClientId_shouldThrowInvalidClientAuthenticationException() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String jwt = "mock-jwt-token";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(jwt);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);

        // Act & Assert
        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("invalid_client_authentication", error.getErrorCode());
        assertTrue(error.getDescription().contains("The OAuth 2.0 parameters do not match the JWT claims."));
    }

    @Test
    void convert_fapiRequestWithInvalidRedirectUri_shouldThrowInvalidClientAuthenticationException() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String jwtRedirectUri = "https://malicious.example.com/callback";
        String jwt = "mock-jwt-token";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(jwt);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.REDIRECT_URI)).thenReturn(jwtRedirectUri);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("invalid_client_authentication", error.getErrorCode());
        assertTrue(error.getDescription().contains("The redirect_uri does not match"));
    }

    @Test
    void convert_fapiRequestWithRequestUri_shouldProcessSuccessfully() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String requestUri = "https://client.example.com/request.jwt";
        String jwt = "mock-jwt-token";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(requestUri);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        HttpResponse<String> mockHttpResponse = mock(HttpResponse.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(mockHttpResponse);
        when(mockHttpResponse.statusCode()).thenReturn(200);
        when(mockHttpResponse.body()).thenReturn(jwt);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);

        PublicKey publicKey = mock(PublicKey.class);
        when(didService.resolvePublicKeyFromDid(clientId)).thenReturn(publicKey);
        when(signedJWT.serialize()).thenReturn("serialized-jwt");
        doNothing().when(jwtService).verifyJWTWithECKey(anyString(), eq(publicKey));

        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        // Mock the workflow
        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-auth-jwt", "openid4vp://...", "nonce-456");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("required_external_user_authentication", error.getErrorCode());

        verify(cacheStoreForOAuth2AuthorizationRequest).putIfAbsent(eq(state), any(OAuth2AuthorizationRequest.class));
    }

    @Test
    void convert_fapiRequestWithTooLongState_answersInvalidRequestToTheRequestObjectRedirectUri() throws Exception {
        // EUD-363: the JAR path (processAuthorizationFlow) enforces the state limit too, once the request
        // object is verified, and answers to the request object's redirect_uri.
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String tooLongState = "s".repeat(STATE_MAX_LENGTH + 1);
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String requestUri = "https://client.example.com/request.jwt";
        String jwt = "mock-jwt-token";

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=" + tooLongState);
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(tooLongState);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn("test-nonce");
        when(request.getParameter(REQUEST_URI)).thenReturn(requestUri);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        HttpResponse<String> mockHttpResponse = mock(HttpResponse.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(mockHttpResponse);
        when(mockHttpResponse.statusCode()).thenReturn(200);
        when(mockHttpResponse.body()).thenReturn(jwt);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);

        PublicKey publicKey = mock(PublicKey.class);
        when(didService.resolvePublicKeyFromDid(clientId)).thenReturn(publicKey);
        when(signedJWT.serialize()).thenReturn("serialized-jwt");
        doNothing().when(jwtService).verifyJWTWithECKey(anyString(), eq(publicKey));

        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRedirectException exception =
                assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

        assertEquals(OAuth2ErrorCodes.INVALID_REQUEST, exception.getError().getErrorCode());
        assertEquals(redirectUri + "?error=invalid_request"
                + "&error_description=state+must+not+exceed+" + STATE_MAX_LENGTH + "+characters"
                + "&state=" + tooLongState
                + "&iss=https%3A%2F%2Fauth.server.com", exception.getError().getUri());
        verify(jwtService).verifyJWTWithECKey("serialized-jwt", publicKey);
        verifyNoInteractions(authorizationRequestBuildWorkflow, cacheStoreForOAuth2AuthorizationRequest);
    }

    @Test
    void convert_fapiRequestWithRedirectUriDifferentCaseAndDefaultPort_shouldStillMatch() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String registeredRedirectUri = "https://client.example.com/callback";
        String requestRedirectUri = "https://client.example.com/callback";
        String jwtRedirectUri = "HTTPS://Client.Example.com:443/callback";
        String requestUri = "https://client.example.com/request.jwt";
        String jwt = "mock-jwt-token";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(requestRedirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(requestUri);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(registeredRedirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        HttpResponse<String> mockHttpResponse = mock(HttpResponse.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(mockHttpResponse);
        when(mockHttpResponse.statusCode()).thenReturn(200);
        when(mockHttpResponse.body()).thenReturn(jwt);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(jwtService.extractClaimFromPayload(payload, OAuth2ParameterNames.REDIRECT_URI)).thenReturn(jwtRedirectUri);

        PublicKey publicKey = mock(PublicKey.class);
        when(didService.resolvePublicKeyFromDid(clientId)).thenReturn(publicKey);
        when(signedJWT.serialize()).thenReturn("serialized-jwt");
        doNothing().when(jwtService).verifyJWTWithECKey(anyString(), eq(publicKey));

        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-auth-jwt", "openid4vp://...", "nonce-456");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("required_external_user_authentication", error.getErrorCode());
    }

    @Test
    void convert_standardRequest_missingRedirectUri_shouldThrowException() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);

        OAuth2AuthenticationException exception = assertThrows(
                OAuth2AuthenticationException.class,
                () -> converter.convert(request)
        );

        assertEquals(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, exception.getError().getErrorCode());
    }

    @Test
    void convert_standardRequest_unsupportedScope_shouldThrowInvalidClientAuthenticationException() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "unsupported_scope";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        // The workflow will throw InvalidScopeException for unsupported scope
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null))
                .thenThrow(new es.in2.vcverifier.verifier.domain.exception.InvalidScopeException(
                        "The requested scope does not contain 'learcredential'."));

        // The exception from the workflow propagates - it won't be an OAuth2AuthorizationCodeRequestAuthenticationException anymore
        assertThrows(es.in2.vcverifier.verifier.domain.exception.InvalidScopeException.class,
                () -> converter.convert(request));
        // EUD-252 (F1): the request is built before it is cached, so a failed build reserves no state
        verify(cacheStoreForOAuth2AuthorizationRequest, never()).putIfAbsent(anyString(), any());
    }

    @Test
    void convert_requestUriResponseNot200_shouldThrowInvalidClientAuthenticationException() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String requestUri = "https://client.example.com/request.jwt";
        String clientName = "Test Client";
        List<String> authorizationGrantTypes = List.of("authorization_code");

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(REQUEST_URI)).thenReturn(requestUri);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        HttpResponse<String> mockHttpResponse = mock(HttpResponse.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenReturn(mockHttpResponse);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("invalid_client_authentication", error.getErrorCode());
        assertTrue(error.getDescription().contains("Failed to retrieve JWT from request_uri: Invalid response."));
    }

    @Test
    void convert_requestUriThrowsIOException_shouldThrowInvalidClientAuthenticationException() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String requestUri = "https://client.example.com/request.jwt";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(requestUri);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class))).thenThrow(new IOException("Simulated IO Exception"));

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("invalid_client_authentication", error.getErrorCode());
        assertTrue(error.getDescription().contains("Failed to retrieve JWT from request_uri."));
    }

    @Test
    void convert_requestUriWithCrLf_logsNoRawLineBreak() {
        // Given: a request_uri trying to forge a log line (CWE-117)
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        Map<String, String> parameters = Map.of(OAuth2ParameterNames.CLIENT_ID, clientId,
                REQUEST_URI, "https://client.example.com/r.jwt\r\nFORGED level=ERROR");
        when(request.getParameter(anyString())).thenAnswer(inv -> parameters.get(inv.<String>getArgument(0)));
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(RegisteredClient.withId("1234")
                .clientId(clientId)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://client.example.com/callback")
                .build());

        // When: the CRLF value is not a URI, so the fetch itself fails after the log line
        List<ILoggingEvent> events = captureConverterLogs(
                () -> assertThrows(IllegalArgumentException.class, () -> converter.convert(request)));

        // Then
        assertTrue(events.stream().anyMatch(e -> e.getFormattedMessage()
                .equals("Retrieving JWT from request_uri: https://client.example.com/r.jwt__FORGED level=ERROR")));
        assertTrue(events.stream().noneMatch(e -> e.getFormattedMessage().contains("\r")
                || e.getFormattedMessage().contains("\n")));
    }

    @Test
    void convert_unknownClientIdWithCrLf_logsNoRawLineBreak() {
        // Given
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getParameter(anyString()))
                .thenAnswer(inv -> OAuth2ParameterNames.CLIENT_ID.equals(inv.getArgument(0)) ? "evil\r\nFORGED" : null);

        // When
        List<ILoggingEvent> events = captureConverterLogs(
                () -> assertThrows(OAuth2AuthenticationException.class, () -> converter.convert(request)));

        // Then
        assertTrue(events.stream().anyMatch(e -> e.getFormattedMessage()
                .equals("Unauthorized client: Client with ID evil__FORGED not found.")));
        assertTrue(events.stream().noneMatch(e -> e.getFormattedMessage().contains("\r")
                || e.getFormattedMessage().contains("\n")));
    }

    private static List<ILoggingEvent> captureConverterLogs(Runnable action) {
        Logger logger = (Logger) LoggerFactory.getLogger(CustomAuthorizationRequestConverter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            action.run();
            return List.copyOf(appender.list);
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void convert_standardRequest_withPkce_shouldCachePkceAdditionalParameters() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "openid learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String codeChallenge = "abc123challenge";
        String codeChallengeMethod = "S256";
        String clientNonce = "test-nonce";

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=openid%20learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE)).thenReturn(codeChallenge);
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD)).thenReturn(codeChallengeMethod);
        when(request.getParameter("max_age")).thenReturn(null);
        when(request.getParameter("access_profile")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-789");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );
        assertEquals("required_external_user_authentication", ex.getError().getErrorCode());

        ArgumentCaptor<OAuth2AuthorizationRequest> captor = ArgumentCaptor.forClass(OAuth2AuthorizationRequest.class);
        verify(cacheStoreForOAuth2AuthorizationRequest).putIfAbsent(eq(state), captor.capture());

        OAuth2AuthorizationRequest cached = captor.getValue();
        Map<String, Object> addl = cached.getAdditionalParameters();

        assertEquals(codeChallenge, addl.get(PkceParameterNames.CODE_CHALLENGE));
        assertEquals(codeChallengeMethod, addl.get(PkceParameterNames.CODE_CHALLENGE_METHOD));
        assertInstanceOf(String.class, addl.get(AUDIT_CORRELATION_ID));
        assertEquals(List.of(addl.get(AUDIT_CORRELATION_ID)), auditTrail.correlationIds());
        // A new QR of the same login can be asked for until the method-selection time ends
        long renewableUntil = assertInstanceOf(Long.class, addl.get(LOGIN_RENEWABLE_UNTIL));
        long expected = Instant.now().plusSeconds(loginSelectionTimeoutSeconds).getEpochSecond();
        assertTrue(renewableUntil >= expected - 2 && renewableUntil <= expected,
                "renewable until " + renewableUntil + ", expected about " + expected);
    }

    @Test
    void convert_standardRequest_ssoTenantBrowserBound_shouldCacheBrowserBindingHash() {
        // Given: a plain OIDC request whose tenant has SSO enabled (binding returns a hash)
        HttpServletRequest request = mock(HttpServletRequest.class,
                withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "openid learcredential";
        String redirectUri = "https://client.example.com/callback";

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        stubPkceParamsNull(request);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("signed-jwt", "openid4vp://...", "nonce"));
        when(ssoBrowserBindingCookie.bind(request)).thenReturn("binding-hash");

        // When
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        // Then: login-page redirect, and the binding hash travels with the cached request
        assertEquals("required_external_user_authentication", ex.getError().getErrorCode());
        ArgumentCaptor<OAuth2AuthorizationRequest> captor = ArgumentCaptor.forClass(OAuth2AuthorizationRequest.class);
        verify(cacheStoreForOAuth2AuthorizationRequest).putIfAbsent(eq(state), captor.capture());
        assertEquals("binding-hash", captor.getValue().getAdditionalParameters().get(BROWSER_BINDING_HASH));
    }

    // ---- EUD-252 (F1): a state already in flight can't be taken over by another /authorize ----

    private static final String DUP_STATE = "dup-state";
    private static final String DUP_REDIRECT_URI = "https://client.example.com/callback";

    /** Plain OIDC /authorize for DUP_STATE, bound with {@code bindingHash} on tenant-a. */
    private HttpServletRequest duplicateStateRequest(String bindingHash) {
        HttpServletRequest request = mock(HttpServletRequest.class,
                withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        String clientId = "test-client-id";
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://verifier.example.com/oidc/authorize"));
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(DUP_STATE);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn("openid");
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(DUP_REDIRECT_URI);
        when(request.getHeader("X-Forwarded-Host")).thenReturn("verifier.example.com");
        when(request.getHeader("X-Forwarded-Proto")).thenReturn("https");
        when(request.getAttribute(es.in2.vcverifier.shared.config.TenantDomainFilter.TENANT_ATTRIBUTE))
                .thenReturn("tenant-a");
        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(DUP_REDIRECT_URI)
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        lenient().when(backendConfig.getUrl()).thenReturn("https://verifier.example.com");
        lenient().when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", "openid4vp://...", "qr", "vp-nonce-new"));
        lenient().when(ssoBrowserBindingCookie.bind(request)).thenReturn(bindingHash);
        return request;
    }

    private static OAuth2AuthorizationRequest inFlight(String bindingHash, String redirectUri) {
        Map<String, Object> addl = new java.util.HashMap<>();
        addl.put("vp_nonce", "vp-nonce-original");
        if (bindingHash != null) {
            addl.put(BROWSER_BINDING_HASH, bindingHash);
        }
        return OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri("https://verifier.example.com")
                .clientId("test-client-id")
                .redirectUri(redirectUri)
                .state(DUP_STATE)
                .additionalParameters(addl)
                .build();
    }

    @Test
    void convert_firstAuthorizeForState_cachesRequestWithVpNonceAndTenant() {
        // Given
        HttpServletRequest request = duplicateStateRequest("hash-a");

        // When
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));

        // Then: one atomic entry carries request, OID4VP nonce and /authorize tenant
        assertEquals("required_external_user_authentication", ex.getError().getErrorCode());
        ArgumentCaptor<OAuth2AuthorizationRequest> captor = ArgumentCaptor.forClass(OAuth2AuthorizationRequest.class);
        verify(cacheStoreForOAuth2AuthorizationRequest).putIfAbsent(eq(DUP_STATE), captor.capture());
        assertEquals("vp-nonce-new", captor.getValue().getAdditionalParameters().get("vp_nonce"));
        assertEquals("tenant-a", captor.getValue().getAdditionalParameters().get("authorize_tenant"));
    }

    @Test
    void convert_stateInFlightFromAnotherBrowser_isRejectedAndOriginalUntouched() {
        // Given: the victim login is in flight, bound to another browser
        HttpServletRequest request = duplicateStateRequest("attacker-hash");
        when(cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(eq(DUP_STATE), any()))
                .thenReturn(inFlight("victim-hash", DUP_REDIRECT_URI));

        // When
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));

        // Then: verifier error page (never the login page), and no replacement
        assertEquals("invalid_client_authentication", ex.getError().getErrorCode());
        assertTrue(ex.getError().getUri().startsWith("https://verifier.example.com/error?"));
        assertTrue(ex.getError().getUri().contains("state+already+in+use"));
        verify(cacheStoreForOAuth2AuthorizationRequest, never()).replace(anyString(), any(), any());
    }

    @Test
    void convert_stateInFlightRetriedBySameBrowser_replacesAtomically() {
        // Given: same browser (same binding), same client and redirect_uri
        HttpServletRequest request = duplicateStateRequest("same-hash");
        OAuth2AuthorizationRequest existing = inFlight("same-hash", DUP_REDIRECT_URI);
        when(cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(eq(DUP_STATE), any())).thenReturn(existing);
        when(cacheStoreForOAuth2AuthorizationRequest.replace(eq(DUP_STATE), same(existing), any())).thenReturn(true);

        // When
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));

        // Then: login page as usual, with the new request (and its nonce) replacing the old one
        assertEquals("required_external_user_authentication", ex.getError().getErrorCode());
        ArgumentCaptor<OAuth2AuthorizationRequest> replacement = ArgumentCaptor.forClass(OAuth2AuthorizationRequest.class);
        verify(cacheStoreForOAuth2AuthorizationRequest).replace(eq(DUP_STATE), same(existing), replacement.capture());
        assertEquals("vp-nonce-new", replacement.getValue().getAdditionalParameters().get("vp_nonce"));
    }

    @Test
    void convert_sameBrowserRetryLosingTheReplaceRace_isRejected() {
        // Given: the entry changed between putIfAbsent and replace
        HttpServletRequest request = duplicateStateRequest("same-hash");
        OAuth2AuthorizationRequest existing = inFlight("same-hash", DUP_REDIRECT_URI);
        when(cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(eq(DUP_STATE), any())).thenReturn(existing);
        when(cacheStoreForOAuth2AuthorizationRequest.replace(eq(DUP_STATE), same(existing), any())).thenReturn(false);

        // When / Then
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));
        assertEquals("invalid_client_authentication", ex.getError().getErrorCode());
    }

    @Test
    void convert_sameBindingButDifferentRedirectUri_isRejected() {
        // Given
        HttpServletRequest request = duplicateStateRequest("same-hash");
        when(cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(eq(DUP_STATE), any()))
                .thenReturn(inFlight("same-hash", "https://client.example.com/other"));

        // When / Then
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));
        assertEquals("invalid_client_authentication", ex.getError().getErrorCode());
        verify(cacheStoreForOAuth2AuthorizationRequest, never()).replace(anyString(), any(), any());
    }

    @Test
    void convert_unboundDuplicateState_isRejected() {
        // Given: SSO-disabled tenant, neither request is bound, so "same browser" can't be proven
        HttpServletRequest request = duplicateStateRequest(null);
        when(cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(eq(DUP_STATE), any()))
                .thenReturn(inFlight(null, DUP_REDIRECT_URI));

        // When / Then
        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class, () -> converter.convert(request));
        assertEquals("invalid_client_authentication", ex.getError().getErrorCode());
        verify(cacheStoreForOAuth2AuthorizationRequest, never()).replace(anyString(), any(), any());
    }

    @Test
    void convert_promptNoneReuseAllowed_shouldNotBindBrowser() {
        // Given: prompt=none with a reusable SSO session → ALLOWED redirect straight to the RP
        HttpServletRequest request = mock(HttpServletRequest.class,
                withSettings().strictness(org.mockito.quality.Strictness.LENIENT));
        String clientId = "test-client-id";
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://verifier.example.com/oidc/authorize"));
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn("s");
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn("https://client.example.com/callback");
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter("prompt")).thenReturn("none");
        when(request.getAttribute(es.in2.vcverifier.shared.config.TenantDomainFilter.TENANT_ATTRIBUTE)).thenReturn("tenant-a");
        stubPkceParamsNull(request);
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(RegisteredClient.withId("1")
                .clientId(clientId)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri("https://client.example.com/callback")
                .build());
        when(reuseSsoSessionWorkflow.reuse(eq("tenant-a"), any(), any(), eq(clientId), anyString()))
                .thenReturn(new ReuseSsoSessionWorkflow.Result(ReuseSsoSessionWorkflow.Result.Status.ALLOWED,
                        "https://client.example.com/callback?code=c&state=s"));

        // When
        assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

        // Then: the RP redirect never carries the login-page browser-binding cookie
        verifyNoInteractions(ssoBrowserBindingCookie);
    }

    @Test
    void convert_standardRequest_withoutPkce_shouldNotCachePkceAdditionalParameters() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "openid learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=openid%20learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE)).thenReturn(null);
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD)).thenReturn(null);
        when(request.getParameter("max_age")).thenReturn(null);
        when(request.getParameter("access_profile")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-000");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException ex = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );
        assertEquals("required_external_user_authentication", ex.getError().getErrorCode());

        ArgumentCaptor<OAuth2AuthorizationRequest> captor = ArgumentCaptor.forClass(OAuth2AuthorizationRequest.class);
        verify(cacheStoreForOAuth2AuthorizationRequest).putIfAbsent(eq(state), captor.capture());

        OAuth2AuthorizationRequest cached = captor.getValue();
        Map<String, Object> addl = cached.getAdditionalParameters();

        assertFalse(addl.containsKey(PkceParameterNames.CODE_CHALLENGE));
        assertFalse(addl.containsKey(PkceParameterNames.CODE_CHALLENGE_METHOD));
    }

    @Test
    void convert_standardRequest_withLoginPageUri_shouldRedirectToCustomLoginPage() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        String loginPageUri = "https://custom-login.example.com/auth";
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        ClientSettings clientSettings = ClientSettings.builder()
                .setting(CLIENT_SETTING_LOGIN_PAGE_URI, loginPageUri)
                .build();
        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .clientSettings(clientSettings)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-123");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("required_external_user_authentication", error.getErrorCode());

        String resultUrl = error.getUri();
        assertNotNull(resultUrl);
        assertTrue(resultUrl.startsWith(loginPageUri), "Redirect should start with custom loginPageUri");
        assertTrue(resultUrl.contains("authRequest="), "Redirect should contain authRequest param");
        assertTrue(resultUrl.contains("state="), "Redirect should contain state param");
        assertFalse(resultUrl.contains("homeUri="), "Redirect should NOT contain homeUri param");
    }

    @Test
    void convert_standardRequest_withoutLoginPageUri_shouldRedirectToPortal() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        stubPkceParamsNull(request);
        stubPortalUrlHeaders(request, "https", "kpmg.example.com:4443");

        when(request.getContextPath()).thenReturn("/verifier");
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://kpmg.example.com:4443/verifier/oidc/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-123");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        OAuth2Error error = exception.getError();
        assertEquals("required_external_user_authentication", error.getErrorCode());

        String resultUrl = error.getUri();
        assertNotNull(resultUrl);
        assertTrue(resultUrl.startsWith("https://kpmg.example.com:4443/verifier/login?"), "Redirect should use tenant portal URL derived from request");
        assertTrue(resultUrl.contains("authRequest="), "Redirect should contain authRequest param");
        assertTrue(resultUrl.contains("state="), "Redirect should contain state param");
        assertFalse(resultUrl.contains("homeUri="), "Redirect should NOT contain homeUri param — the login logo is no longer clickable");
    }

    @Test
    void convert_standardRequest_usesContextPathFromRequest_noHardcodedVerifierPrefix() {
        // Given a servlet context-path different from the legacy "/verifier" nginx prefix,
        // the redirect URL must honour that context-path dynamically.
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        stubPkceParamsNull(request);
        stubPortalUrlHeaders(request, "https", "tenant.example.com");

        when(request.getContextPath()).thenReturn("/custom-ctx");
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://tenant.example.com/custom-ctx/oidc/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-ctx");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        String resultUrl = exception.getError().getUri();
        assertNotNull(resultUrl);
        assertTrue(resultUrl.startsWith("https://tenant.example.com/custom-ctx/login?"),
                "Redirect must use the servlet context-path, not a hardcoded /verifier prefix");
        assertFalse(resultUrl.contains("/verifier/login"),
                "Redirect must not contain the hardcoded /verifier/login path");
    }

    @Test
    void convert_fapiRequestWithMismatchedScope_errorUrlUsesContextPathFromRequest() {
        // Given an invalid FAPI request, the error redirect URL must also be built from request.getContextPath(),
        // not the hardcoded "/verifier/error".
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String jwt = "mock-jwt-token";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        List<String> authorizationGrantTypes = List.of("authorization_code");
        stubPkceParamsNull(request);
        stubPortalUrlHeaders(request, "https", "tenant.example.com");

        when(request.getContextPath()).thenReturn("/custom-ctx");
        when(request.getRequestURL()).thenReturn(new StringBuffer("https://tenant.example.com/custom-ctx/oidc/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(jwt);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantTypes(grantTypes -> authorizationGrantTypes.forEach(grantType -> grantTypes.add(new AuthorizationGrantType(grantType))))
                .redirectUris(uris -> uris.add(redirectUri))
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);

        SignedJWT signedJWT = mock(SignedJWT.class);
        Payload payload = mock(Payload.class);
        when(signedJWT.getPayload()).thenReturn(payload);
        when(jwtService.parseJWT(jwt)).thenReturn(signedJWT);

        OAuth2AuthorizationCodeRequestAuthenticationException exception = assertThrows(
                AuthorizationRedirectException.class,
                () -> converter.convert(request)
        );

        String errorUrl = exception.getError().getUri();
        assertNotNull(errorUrl);
        assertTrue(errorUrl.startsWith("https://tenant.example.com/custom-ctx/error?"),
                "Error redirect must use the servlet context-path, not a hardcoded /verifier prefix");
        assertFalse(errorUrl.contains("/verifier/error"),
                "Error redirect must not contain the hardcoded /verifier/error path");
    }

    @Test
    void convert_standardRequestWithValidMaxAge_shouldProceedWithoutWarning() {
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String state = "test-state";
        String scope = "learcredential";
        String redirectUri = "https://client.example.com/callback";
        String clientName = "Test Client";
        String clientNonce = "test-nonce";
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state&max_age=120");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(clientNonce);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter("max_age")).thenReturn("120");

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName(clientName)
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();

        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                "signed-jwt", "openid4vp://...", "nonce-max-age-valid");
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

        assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));
    }

    @Test
    void convert_standardRequestWithNegativeMaxAge_shouldReturnInvalidRequestAndLogSanitizedWarning() {
        Logger logger = (Logger) LoggerFactory.getLogger(CustomAuthorizationRequestConverter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            HttpServletRequest request = mock(HttpServletRequest.class);
            String clientId = "test-client-id";
            String state = "test-state";
            String scope = "learcredential";
            String redirectUri = "https://client.example.com/callback";
            String clientName = "Test Client";
            String clientNonce = "test-nonce";
            stubPkceParamsNull(request);

            when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
            when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state&max_age=-5");
            when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
            when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
            when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
            when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
            when(request.getParameter(NONCE)).thenReturn(clientNonce);
            when(request.getParameter(REQUEST_URI)).thenReturn(null);
            when(request.getParameter("request")).thenReturn(null);
            when(request.getParameter("max_age")).thenReturn("-5");

            RegisteredClient registeredClient = RegisteredClient.withId("1234")
                    .clientId(clientId)
                    .clientName(clientName)
                    .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                    .redirectUri(redirectUri)
                    .build();

            when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
            when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

            AuthorizationRedirectException exception =
                    assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

            // OIDC Core §3.1.2.6: malformed max_age → invalid_request to the validated redirect_uri
            assertEquals("invalid_request", exception.getError().getErrorCode());
            assertEquals("https://client.example.com/callback?error=invalid_request"
                    + "&error_description=max_age+must+be+a+non-negative+integer&state=test-state"
                    + "&iss=https%3A%2F%2Fauth.server.com", exception.getError().getUri());
            verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
            assertTrue(appender.list.stream().anyMatch(event -> event.getLevel() == Level.WARN
                    && event.getFormattedMessage().equals(
                            "event=authorize_max_age_invalid clientId=test-client-id type=String value=-5")));
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void convert_standardRequestWithoutState_passesTheStateLengthCheck() {
        // EUD-363: a missing state is not "too long" — the request goes on to the next check (here, a
        // malformed max_age), so the invalid_request it gets is that one, without a state.
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String redirectUri = "https://client.example.com/callback";
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&max_age=-5");
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(null);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn("learcredential");
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
        when(request.getParameter(NONCE)).thenReturn(null);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);
        when(request.getParameter("max_age")).thenReturn("-5");

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri(redirectUri)
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRedirectException exception =
                assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

        assertEquals("invalid_request", exception.getError().getErrorCode());
        assertEquals("https://client.example.com/callback?error=invalid_request"
                + "&error_description=max_age+must+be+a+non-negative+integer"
                + "&iss=https%3A%2F%2Fauth.server.com", exception.getError().getUri());
    }

    @Test
    void convert_standardRequestWithTooLongStateAndUnregisteredRedirectUri_showsTheVerifierErrorPage() {
        // EUD-363: the state length is only checked once the redirect_uri is validated, so an
        // unregistered redirect_uri is never sent the invalid_request (RFC 6749 §4.1.2.1).
        HttpServletRequest request = mock(HttpServletRequest.class);
        String clientId = "test-client-id";
        String tooLongState = "s".repeat(STATE_MAX_LENGTH + 1);
        stubPkceParamsNull(request);

        when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
        when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=" + tooLongState);
        when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
        when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(tooLongState);
        when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn("learcredential");
        when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn("https://attacker.example.com/callback");
        when(request.getParameter(NONCE)).thenReturn(null);
        when(request.getParameter(REQUEST_URI)).thenReturn(null);
        when(request.getParameter("request")).thenReturn(null);

        RegisteredClient registeredClient = RegisteredClient.withId("1234")
                .clientId(clientId)
                .clientName("Test Client")
                .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                .redirectUri("https://client.example.com/callback")
                .build();
        when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
        when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

        AuthorizationRedirectException exception =
                assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

        assertEquals("invalid_client_authentication", exception.getError().getErrorCode());
        assertTrue(exception.getError().getDescription().contains("The redirect_uri does not match"));
        assertFalse(exception.getError().getUri().startsWith("https://attacker.example.com"));
        verifyNoInteractions(authorizationRequestBuildWorkflow, cacheStoreForOAuth2AuthorizationRequest);
    }

    @Test
    void convert_standardRequestWithMaxAgeAboveMaxTtlCeiling_shouldIgnoreItAndLogWarning() {
        // W3 (review): max_age=Long.MAX_VALUE used to reach TenantSsoPolicy.evaluate and
        // overflow Instant.plusSeconds (ArithmeticException -> 500 instead of login_required).
        // It must now be treated as invalid at parse time, same as a negative value.
        Logger logger = (Logger) LoggerFactory.getLogger(CustomAuthorizationRequestConverter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            HttpServletRequest request = mock(HttpServletRequest.class);
            String clientId = "test-client-id";
            String state = "test-state";
            String scope = "learcredential";
            String redirectUri = "https://client.example.com/callback";
            String clientName = "Test Client";
            String clientNonce = "test-nonce";
            stubPkceParamsNull(request);

            when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
            when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state&max_age=9223372036854775807");
            when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
            when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
            when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
            when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
            when(request.getParameter(NONCE)).thenReturn(clientNonce);
            when(request.getParameter(REQUEST_URI)).thenReturn(null);
            when(request.getParameter("request")).thenReturn(null);
            when(request.getParameter("max_age")).thenReturn(String.valueOf(Long.MAX_VALUE));

            RegisteredClient registeredClient = RegisteredClient.withId("1234")
                    .clientId(clientId)
                    .clientName(clientName)
                    .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                    .redirectUri(redirectUri)
                    .build();

            when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
            when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

            AuthorizationRequestBuildWorkflow.Result workflowResult = new AuthorizationRequestBuildWorkflow.Result(
                    "signed-jwt", "openid4vp://...", "nonce-max-age-overflow");
            when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(registeredClient, scope, state, null)).thenReturn(workflowResult);

            assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

            assertTrue(appender.list.stream().anyMatch(event ->
                    event.getFormattedMessage().equals(
                            "event=sso_max_age_invalid reason=exceeds_max_ttl value=9223372036854775807")));
        } finally {
            logger.detachAppender(appender);
        }
    }

    @Test
    void convert_standardRequestWithNonNumericMaxAgeContainingCrlf_shouldReturnInvalidRequestAndLogSanitizedTruncatedWarning() {
        Logger logger = (Logger) LoggerFactory.getLogger(CustomAuthorizationRequestConverter.class);
        ListAppender<ILoggingEvent> appender = new ListAppender<>();
        appender.start();
        logger.addAppender(appender);
        try {
            // Crafted value: not a number, embeds CR/LF/TAB (log forging attempt) and is longer
            // than the 64-char cap, to exercise every branch of sanitizeForLog.
            String maliciousMaxAge = "not-a-number\r\nevent=forged_log_line\tvalue=" + "x".repeat(40);

            HttpServletRequest request = mock(HttpServletRequest.class);
            String clientId = "test-client-id";
            String state = "test-state";
            String scope = "learcredential";
            String redirectUri = "https://client.example.com/callback";
            String clientName = "Test Client";
            String clientNonce = "test-nonce";
            stubPkceParamsNull(request);

            when(request.getRequestURL()).thenReturn(new StringBuffer("https://client.example.com/authorize"));
            when(request.getQueryString()).thenReturn("client_id=test-client-id&scope=learcredential&state=test-state");
            when(request.getParameter(OAuth2ParameterNames.CLIENT_ID)).thenReturn(clientId);
            when(request.getParameter(OAuth2ParameterNames.STATE)).thenReturn(state);
            when(request.getParameter(OAuth2ParameterNames.SCOPE)).thenReturn(scope);
            when(request.getParameter(OAuth2ParameterNames.REDIRECT_URI)).thenReturn(redirectUri);
            when(request.getParameter(NONCE)).thenReturn(clientNonce);
            when(request.getParameter(REQUEST_URI)).thenReturn(null);
            when(request.getParameter("request")).thenReturn(null);
            when(request.getParameter("max_age")).thenReturn(maliciousMaxAge);

            RegisteredClient registeredClient = RegisteredClient.withId("1234")
                    .clientId(clientId)
                    .clientName(clientName)
                    .authorizationGrantType(new AuthorizationGrantType("authorization_code"))
                    .redirectUri(redirectUri)
                    .build();

            when(registeredClientRepository.findByClientId(clientId)).thenReturn(registeredClient);
            when(backendConfig.getUrl()).thenReturn("https://auth.server.com");

            AuthorizationRedirectException exception =
                    assertThrows(AuthorizationRedirectException.class, () -> converter.convert(request));

            // The raw value is never echoed back to the client either
            assertEquals("invalid_request", exception.getError().getErrorCode());
            assertFalse(exception.getError().getUri().contains("forged"));
            assertTrue(appender.list.stream().anyMatch(event -> {
                String message = event.getFormattedMessage();
                return message.startsWith("event=authorize_max_age_invalid clientId=test-client-id type=String value=")
                        && !message.contains("\r")
                        && !message.contains("\n")
                        && !message.contains("\t")
                        && message.contains("...(truncated)");
            }), "Expected a sanitized, truncated warning with no raw CR/LF/TAB from the attacker-controlled value");
        } finally {
            logger.detachAppender(appender);
        }
    }

    private void stubPkceParamsNull(HttpServletRequest request) {
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE)).thenReturn(null);
        when(request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD)).thenReturn(null);
        // Only read on the plain path (JAR takes max_age from the request object).
        lenient().when(request.getParameter("max_age")).thenReturn(null);
        when(request.getParameter("access_profile")).thenReturn(null);
    }

    private void stubPortalUrlHeaders(HttpServletRequest request, String scheme, String host) {
        when(request.getHeader("X-Forwarded-Host")).thenReturn(host);
        when(request.getHeader("X-Forwarded-Proto")).thenReturn(scheme);
    }
}
