package es.in2.vcverifier.oauth2.infrastructure.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
import es.in2.vcverifier.oauth2.application.workflow.ClientCredentialsValidationWorkflow;
import es.in2.vcverifier.oauth2.application.workflow.TokenGenerationWorkflow;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationCodeData;
import es.in2.vcverifier.oauth2.domain.model.RefreshTokenDataCache;
import es.in2.vcverifier.oauth2.domain.port.OAuth2M2MAuditPort;
import es.in2.vcverifier.oauth2.domain.port.TenantPowerDomainPort;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomAuthenticationProvider;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomAuthorizationRequestConverter;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomErrorResponseHandler;
import es.in2.vcverifier.oauth2.infrastructure.filter.CustomTokenRequestConverter;
import es.in2.vcverifier.oauth2.infrastructure.filter.PublicClientRefreshTokenAuthenticationConverter;
import es.in2.vcverifier.oauth2.infrastructure.filter.PublicClientRefreshTokenAuthenticationProvider;
import es.in2.vcverifier.oauth2.infrastructure.filter.UnregisteredM2MClientAuthenticationConverter;
import es.in2.vcverifier.oauth2.infrastructure.filter.UnregisteredM2MClientAuthenticationProvider;
import es.in2.vcverifier.oauth2.application.workflow.WalletLoginWorkflow;
import es.in2.vcverifier.verifier.application.workflow.AuthorizationRequestBuildWorkflow;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import es.in2.vcverifier.shared.domain.port.AuditTrailPort;
import es.in2.vcverifier.verifier.domain.port.AuthenticationAuditPort;
import es.in2.vcverifier.verifier.domain.port.TenantLoginMethodsPort;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.shared.crypto.JWTService;
import es.in2.vcverifier.sso.infrastructure.web.SsoBrowserBindingCookie;
import es.in2.vcverifier.sso.infrastructure.web.SsoSessionLogoutFailureHandler;
import es.in2.vcverifier.sso.infrastructure.web.SsoSessionLogoutHandler;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;

import java.net.http.HttpClient;
import java.util.Arrays;
import java.util.Set;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.authentication.JwtClientAssertionDecoderFactory;
import org.springframework.security.oauth2.server.authorization.authentication.OAuth2RefreshTokenAuthenticationProvider;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@RequiredArgsConstructor
public class AuthorizationServerConfig {

    private static final String AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED = "authorization_response_iss_parameter_supported";
    private static final String ACR_VALUES_SUPPORTED = "acr_values_supported";
    private static final String CLAIMS_PARAMETER_SUPPORTED = "claims_parameter_supported";

    private final CryptoComponent cryptoComponent;
    private final DIDService didService;
    private final JWTService jwtService;
    private final CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    private final BackendConfig backendConfig;
    private final RegisteredClientRepository registeredClientRepository;
    private final CacheStore<AuthorizationCodeData> cacheStoreForAuthorizationCodeData;
    private final ObjectMapper objectMapper;
    private final RegisteredClientsCorsConfig registeredClientsCorsConfig;
    private final CacheStore<RefreshTokenDataCache> refreshTokenDataCacheCacheStore;
    private final HttpClient httpClient;
    private final AuthorizationRequestBuildWorkflow authorizationRequestBuildWorkflow;
    private final ClientCredentialsValidationWorkflow clientCredentialsValidationWorkflow;
    private final TokenGenerationWorkflow tokenGenerationWorkflow;
    private final SafeUrlValidator safeUrlValidator;
    private final es.in2.vcverifier.verifier.domain.service.SchemaProfileRegistry schemaProfileRegistry;
    private final Set<String> allowedClientsOrigins;
    private final ReuseSsoSessionWorkflow reuseSsoSessionWorkflow;
    private final SsoSessionLogoutHandler ssoSessionLogoutHandler;
    private final SsoSessionLogoutFailureHandler ssoSessionLogoutFailureHandler;
    private final OAuth2M2MAuditPort oAuth2M2MAuditPort;
    private final TenantPowerDomainPort tenantPowerDomainPort;
    private final AuthenticationAuditPort authenticationAuditPort;
    private final AuditTrailPort auditTrailPort;
    private final SsoBrowserBindingCookie ssoBrowserBindingCookie;
    private final TenantLoginMethodsPort tenantLoginMethodsPort;
    private final DcqlProfileResolver dcqlProfileResolver;
    private final WalletLoginWorkflow walletLoginWorkflow;

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http, OAuth2AuthorizationService oAuth2AuthorizationService) throws Exception {
        OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);

        http
                .cors(cors -> cors.configurationSource(registeredClientsCorsConfig.registeredClientsCorsConfigurationSource()))
                .getConfigurer(OAuth2AuthorizationServerConfigurer.class)
                .clientAuthentication(clientAuthentication ->
                        clientAuthentication
                                // Lets an unregistered M2M client through this step so the token-endpoint
                                // pipeline (CustomTokenRequestConverter / CustomAuthenticationProvider) can
                                // validate its credential and derive its real identity/tenant. Pre-registered
                                // clients are untouched — Spring's built-in converters/providers still handle them.
                                .authenticationConverter(new UnregisteredM2MClientAuthenticationConverter(registeredClientRepository))
                                .authenticationProvider(new UnregisteredM2MClientAuthenticationProvider())
                                // Same idea, for a PRE-registered PUBLIC client (no secret, PKCE-login)
                                // making a refresh_token request: Spring's built-in "none"-method
                                // converter/provider only cover the authorization_code grant (PKCE
                                // validation doesn't apply to refresh), so without this such a client
                                // is rejected with a bare 401 before ever reaching
                                // CustomTokenRequestConverter / CustomAuthenticationProvider.
                                .authenticationConverter(new PublicClientRefreshTokenAuthenticationConverter(registeredClientRepository))
                                .authenticationProvider(new PublicClientRefreshTokenAuthenticationProvider(registeredClientRepository))
                )
                .authorizationEndpoint(authorizationEndpoint ->
                        authorizationEndpoint
                                // Adds an AuthenticationConverter (pre-processor) used when attempting to extract
                                // an OAuth2 authorization request (or consent) from HttpServletRequest to an instance
                                // of OAuth2AuthorizationCodeRequestAuthenticationToken or OAuth2AuthorizationConsentAuthenticationToken.
                                .authorizationRequestConverter(new CustomAuthorizationRequestConverter(didService,jwtService,cacheStoreForOAuth2AuthorizationRequest,backendConfig,registeredClientRepository, backendConfig.isFapiNonceRequired(),backendConfig.getLoginSelectionTimeoutSeconds(),httpClient,authorizationRequestBuildWorkflow,safeUrlValidator,reuseSsoSessionWorkflow,ssoBrowserBindingCookie,tenantLoginMethodsPort,dcqlProfileResolver,walletLoginWorkflow,auditTrailPort))
                                .errorResponseHandler(new CustomErrorResponseHandler(allowedClientsOrigins, backendConfig))
                )
                .tokenEndpoint(tokenEndpoint ->
                        tokenEndpoint
                                .accessTokenRequestConverter(new CustomTokenRequestConverter(clientCredentialsValidationWorkflow, cacheStoreForAuthorizationCodeData, refreshTokenDataCacheCacheStore, oAuth2M2MAuditPort))
                                .authenticationProvider(new CustomAuthenticationProvider(registeredClientRepository,backendConfig,objectMapper, refreshTokenDataCacheCacheStore, oAuth2AuthorizationService, tokenGenerationWorkflow, schemaProfileRegistry, oAuth2M2MAuditPort, authenticationAuditPort, auditTrailPort, tenantPowerDomainPort))
                                // Refresh tokens are also registered in OAuth2AuthorizationService (needed
                                // for RP-Initiated Logout's id_token_hint lookup — see getOAuth2RefreshToken),
                                // which means Spring's own built-in OAuth2RefreshTokenAuthenticationProvider
                                // would ALSO find and happily process a refresh_token grant for it — using
                                // generic token issuance with none of our VC-derived claims, tenant scoping,
                                // or one-time-use rotation check. Provider list order is append-only via this
                                // DSL (CustomAuthenticationProvider, which already handles this token type
                                // correctly, is appended AFTER Spring's default), so the built-in one would
                                // win the race. Remove it so ours is the only one that ever runs.
                                .authenticationProviders(providers ->
                                        providers.removeIf(OAuth2RefreshTokenAuthenticationProvider.class::isInstance))
                )
                // Override the client_assertion aud validation: the request-derived issuer includes the
                // /verifier context-path, but legacy clients sign the assertion with the clean public URL.
                // The custom decoder factory accepts the audience with and without the context-path.
                .clientAuthentication(clientAuthentication ->
                        clientAuthentication.authenticationProviders(authProviders ->
                                authProviders.forEach(authProvider -> {
                                    if (authProvider instanceof JwtClientAssertionAuthenticationProvider jwtClientAssertionProvider) {
                                        JwtClientAssertionDecoderFactory decoderFactory = new JwtClientAssertionDecoderFactory();
                                        decoderFactory.setJwtValidatorFactory(new ClientAssertionJwtValidatorFactory());
                                        jwtClientAssertionProvider.setJwtDecoderFactory(decoderFactory);
                                    }
                                })))
                // RFC 9207 §3: every authorization response (code and errors) carries iss — advertised
                // in both the OAuth 2.0 (RFC 8414) and the OIDC discovery metadata.
                .authorizationServerMetadataEndpoint(metadataEndpoint ->
                        metadataEndpoint.authorizationServerMetadataCustomizer(builder -> builder
                                .claim(AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED, true)))
                .oidc(oidc -> oidc
                        .userInfoEndpoint(userInfoEndpoint -> userInfoEndpoint
                                .userInfoMapper(new IdTokenUserInfoMapper()))
                        // US-06 (AD-1): enganche del Single Logout tras la validación estándar
                        // RP-Initiated Logout (id_token_hint / post_logout_redirect_uri) — no
                        // reimplementa esa validación, solo decora el resultado (éxito/fallo).
                        .logoutEndpoint(logoutEndpoint -> logoutEndpoint
                                .logoutResponseHandler(ssoSessionLogoutHandler)
                                .errorResponseHandler(ssoSessionLogoutFailureHandler)
                        )
                        // US-06 (ADR-107): refleja soporte de Back-Channel Logout 1.0 en la
                        // metadata OIDC. No hay setter tipado en OidcProviderConfiguration.Builder
                        // para estos claims (verificado contra Spring AS 1.5.6) — se añaden vía
                        // .claim(...) genérico, aditivo sobre los defaults del framework
                        // (issuer, endpoints, algoritmos), sin sobrescribirlos.
                        .providerConfigurationEndpoint(providerConfigurationEndpoint ->
                                providerConfigurationEndpoint.providerConfigurationCustomizer(builder -> builder
                                        .claim("backchannel_logout_supported", true)
                                        .claim("backchannel_logout_session_supported", true)
                                        .claim("frontchannel_logout_supported", false)
                                        .claim(AUTHORIZATION_RESPONSE_ISS_PARAMETER_SUPPORTED, true)
                                        .claim(ACR_VALUES_SUPPORTED, Arrays.stream(AssuranceLevel.values())
                                                .map(AssuranceLevel::acrValue)
                                                .toList())
                                        .claim(CLAIMS_PARAMETER_SUPPORTED, true)
                                )
                        )
                );

        return http.build();
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        JWKSet jwkSet = new JWKSet(cryptoComponent.getECKey());
        return ( jwkSelector, context ) -> jwkSelector.select(jwkSet);
    }

    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        // Spring Authorization Server sets the aud claim to the client_id.
        // No custom audience validation needed — the AS already validates the token
        // against registered clients. Adding a URL-based aud check would break
        // multi-tenant (different subdomains) and mismatches with client_id-based aud.
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtCustomizer() {
        return context -> {
            if (OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                context.getJwsHeader().algorithm(SignatureAlgorithm.ES256);
            }
        };
    }

    // Customiza los endpoint del Authorization Server
    // Issuer is NOT set — Spring derives it dynamically from the incoming request
    // (via ForwardedHeaderFilter), enabling multi-tenant subdomain support.
    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .authorizationEndpoint("/oidc/authorize")
                .deviceAuthorizationEndpoint("/oidc/device_authorization")
                .deviceVerificationEndpoint("/oidc/device_verification")
                .tokenEndpoint("/oidc/token")
                .tokenIntrospectionEndpoint("/oidc/introspect")
                .tokenRevocationEndpoint("/oidc/revoke")
                .jwkSetEndpoint("/oidc/jwks")
                .oidcLogoutEndpoint("/oidc/logout")
                .oidcUserInfoEndpoint("/oidc/userinfo")
                .oidcClientRegistrationEndpoint("/oidc/register")
                .build();
    }

}
