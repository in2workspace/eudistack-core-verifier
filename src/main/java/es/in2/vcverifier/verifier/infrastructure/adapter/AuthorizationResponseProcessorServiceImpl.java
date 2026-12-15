package es.in2.vcverifier.verifier.infrastructure.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.domain.exception.JWTClaimMissingException;
import es.in2.vcverifier.shared.domain.exception.JWTParsingException;
import es.in2.vcverifier.shared.domain.exception.JWTVerificationException;
import es.in2.vcverifier.shared.domain.util.AuthorizationResponseUri;
import es.in2.vcverifier.oauth2.domain.exception.LevelNotMetException;
import es.in2.vcverifier.oauth2.domain.exception.LoginTimeoutException;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationCodeData;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.shared.domain.model.AuthenticationResult;
import es.in2.vcverifier.shared.domain.model.CertificateAuthentication;
import es.in2.vcverifier.shared.domain.model.CredentialAuthentication;
import es.in2.vcverifier.shared.domain.model.SessionOrigin;
import es.in2.vcverifier.shared.domain.model.sdjwt.SdJwtVerificationResult;
import es.in2.vcverifier.verifier.domain.model.AuthResponseResult;
import es.in2.vcverifier.verifier.domain.exception.BumpedFormatTemporarilyDisabledException;
import es.in2.vcverifier.verifier.domain.exception.CredentialRevokedException;
import es.in2.vcverifier.verifier.domain.exception.CredentialSchemaValidationException;
import es.in2.vcverifier.verifier.domain.exception.CredentialExpiredException;
import es.in2.vcverifier.verifier.domain.exception.CredentialNotActiveException;
import es.in2.vcverifier.verifier.domain.exception.IssuerNotAuthorizedException;
import es.in2.vcverifier.verifier.domain.exception.LoginTenantMismatchException;
import es.in2.vcverifier.verifier.domain.exception.LegacyFormatSunsetClosedException;
import es.in2.vcverifier.verifier.domain.exception.UnknownCredentialFormatException;
import es.in2.vcverifier.verifier.domain.model.dispatch.DispatchDecision;
import es.in2.vcverifier.verifier.domain.model.validation.ValidationResult;
import es.in2.vcverifier.verifier.domain.port.CredentialVerificationLoggerPort;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import es.in2.vcverifier.verifier.domain.service.CredentialSchemaDispatcher;
import es.in2.vcverifier.verifier.domain.service.CredentialStatusVerifier;
import es.in2.vcverifier.verifier.domain.service.CredentialValidator;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import es.in2.vcverifier.shared.crypto.SdJwtVerificationService;
import es.in2.vcverifier.verifier.domain.service.VpService;
import es.in2.vcverifier.oauth2.infrastructure.adapter.SseEmitterStore;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.text.ParseException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static es.in2.vcverifier.shared.domain.util.Constants.*;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.sanitize;
import static org.springframework.security.oauth2.core.oidc.IdTokenClaimNames.NONCE;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthorizationResponseProcessorServiceImpl implements AuthorizationResponseProcessorService {

    /** RFC 6749 section 4.1.2.1 error codes a wallet error may be passed on as. */
    private static final Set<String> RP_ERROR_CODES = Set.of(
            OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, OAuth2ErrorCodes.ACCESS_DENIED,
            OAuth2ErrorCodes.UNSUPPORTED_RESPONSE_TYPE, OAuth2ErrorCodes.INVALID_SCOPE, OAuth2ErrorCodes.SERVER_ERROR,
            OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE);
    private static final String WALLET_ERROR_DESCRIPTION = "the wallet did not complete the presentation";

    private final CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    private final CacheStore<AuthorizationCodeData> cacheStoreForAuthorizationCodeData;
    private final VpService vpService;
    private final SdJwtVerificationService sdJwtVerificationService;
    private final ObjectMapper objectMapper;
    private final RegisteredClientRepository registeredClientRepository;
    private final OAuth2AuthorizationService oAuth2AuthorizationService;
    private final SseEmitterStore sseEmitterStore;
    private final BackendConfig backendConfig;
    private final CryptoComponent cryptoComponent;
    private final List<CredentialStatusVerifier> credentialStatusVerifiers;
    private final CredentialSchemaDispatcher credentialSchemaDispatcher;
    private final CredentialVerificationLoggerPort credentialVerificationLogger;
    private final DcqlProfileResolver dcqlProfileResolver;
    private final CredentialValidator credentialValidator;

    @Override
    public AuthResponseResult handleAuthResponse(String state, String vpToken, String tenant){
        log.info("Processing authorization response");

        boolean verificationLogged = false;
        String configurationId = null;
        Throwable verificationFailure = null;

        try {
            OAuth2AuthorizationRequest oAuth2AuthorizationRequest = consumeCachedRequest(state, tenant);
            checkLoginNotExpired(state, oAuth2AuthorizationRequest);

            // OID4VP nonce of this login — cached in the same entry by the same /authorize call.
            Object vpNonceValue = oAuth2AuthorizationRequest.getAdditionalParameters().get(VP_NONCE);
            String cachedVpNonce = vpNonceValue instanceof String n ? n : null;

            JsonNode credentialJson = verifyPresentation(state, vpToken, cachedVpNonce, oAuth2AuthorizationRequest.getScopes());
            configurationId = dispatchCredential(state, credentialJson);

            verificationLogged = true;
            credentialVerificationLogger.logVerifiedOk(configurationId);

            CredentialAuthentication authentication =
                    credentialAuthentication(credentialJson, oAuth2AuthorizationRequest.getScopes(), Instant.now());
            requireEssentialLevel(state, oAuth2AuthorizationRequest, authentication.acr());
            return issueCodeForVerifiedLogin(state, oAuth2AuthorizationRequest, authentication);

        } catch (LoginTenantMismatchException e) {
            // SSE already sent in consumeCachedRequest; must precede NoSuchElementException (its supertype)
            log.warn("Authorization response tenant mismatch for state: {}", sanitize(state));
            verificationFailure = e;
            throw e;
        } catch (NoSuchElementException e) {
            // State not found in cache (expired or invalid)
            log.error("State not found or expired: {}", sanitize(state));
            sseEmitterStore.sendValidationFailed(state, "INVALID_STATE", "State not found or expired");
            verificationFailure = e;
            throw e;
        } catch (CredentialExpiredException e) {
            log.error("Credential has expired: {}", e.getMessage());
            sseEmitterStore.sendValidationFailed(state, "CREDENTIAL_EXPIRED", "The credential has expired");
            verificationFailure = e;
            throw e;
        } catch (CredentialNotActiveException e) {
            log.error("Credential not yet active: {}", e.getMessage());
            sseEmitterStore.sendValidationFailed(state, "CREDENTIAL_NOT_ACTIVE", "The credential is not yet active");
            verificationFailure = e;
            throw e;
        } catch (IssuerNotAuthorizedException e) {
            log.error("Issuer not authorized: {}", e.getMessage());
            sseEmitterStore.sendValidationFailed(state, "ISSUER_NOT_TRUSTED", "The credential issuer is not trusted");
            verificationFailure = e;
            throw e;
        } catch (LoginTimeoutException | LevelNotMetException | CredentialRevokedException | JWTVerificationException | OAuth2AuthenticationException
                 | LegacyFormatSunsetClosedException | BumpedFormatTemporarilyDisabledException | UnknownCredentialFormatException e) {
            // Already sent SSE event in the step that failed, just re-throw
            verificationFailure = e;
            throw e;
        } catch (Exception e) {
            // Catch-all for unexpected errors
            log.error("Unexpected error during VP validation: {}", e.getMessage(), e);
            sseEmitterStore.sendValidationFailed(state, "VALIDATION_ERROR", "Validation failed: " + e.getMessage());
            verificationFailure = e;
            throw e;
        } finally {
            if (!verificationLogged) {
                credentialVerificationLogger.logVerifiedError(configurationId, verificationFailure);
            }
        }
    }

    /**
     * Takes (single use) the login cached at /authorize for {@code state} and checks the wallet answers
     * through the same tenant. Throws {@link NoSuchElementException} for an unknown/expired state.
     */
    private OAuth2AuthorizationRequest consumeCachedRequest(String state, String tenant) {
        // Taken atomically: if the browser aborted the login (login timeout) first, this
        // presentation must not complete it, and vice versa.
        OAuth2AuthorizationRequest oAuth2AuthorizationRequest = cacheStoreForOAuth2AuthorizationRequest.remove(state);
        if (oAuth2AuthorizationRequest == null) {
            throw new NoSuchElementException("No pending login for this state");
        }

        // EUD-252 (F1): the wallet must answer through the tenant the login was started on.
        // Requests cached without a tenant (no tenant resolvable at /authorize) are not checked.
        Object authorizeTenant = oAuth2AuthorizationRequest.getAdditionalParameters().get(AUTHORIZE_TENANT);
        if (authorizeTenant != null && !authorizeTenant.equals(tenant)) {
            sseEmitterStore.sendValidationFailed(state, "TENANT_MISMATCH",
                    "Authorization response received through a different tenant");
            throw new LoginTenantMismatchException("Authorization response tenant does not match the login's tenant");
        }
        return oAuth2AuthorizationRequest;
    }

    private void checkLoginNotExpired(String state, OAuth2AuthorizationRequest oAuth2AuthorizationRequest) {
        Instant issueTime = Instant.now();
        Object expirationLoginValue = oAuth2AuthorizationRequest.getAdditionalParameters().get(EXPIRATION);

        if (expirationLoginValue == null) {
            sseEmitterStore.sendValidationFailed(state, "INVALID_REQUEST", "Start time is missing from login request");
            throw new LoginTimeoutException("Start time is missing from login request");
        }
        if (issueTime.getEpochSecond() >= (long) expirationLoginValue) {
            sseEmitterStore.sendValidationFailed(state, "LOGIN_TIMEOUT", "Login time has expired");
            throw new LoginTimeoutException("Login time has expired");
        }
    }

    /**
     * Decodes the VP token (legacy string or DCQL object) and verifies it by format. Decoding errors
     * propagate untouched (the caller's catch-all reports them); verification errors are reported
     * here with their specific {@code validation_failed} code.
     */
    private JsonNode verifyPresentation(String state, String encodedPresentation, String cachedVpNonce, Set<String> scopes) {
        // Decode the presentation from Base64
        String decodedVpToken = new String(Base64.getDecoder().decode(encodedPresentation), StandardCharsets.UTF_8);

        // Detect DCQL format (JSON object) vs legacy format (direct JWT/SD-JWT string)
        String resolvedVpToken = extractVpTokenFromPossibleDcql(decodedVpToken);

        log.info("Decoded VP Token (format={})", isSdJwt(resolvedVpToken) ? "sd-jwt" : "jwt");

        try {
            return isSdJwt(resolvedVpToken)
                    ? verifySdJwtPresentation(state, resolvedVpToken, cachedVpNonce, scopes)
                    : verifyJwtPresentation(state, resolvedVpToken, cachedVpNonce);
        } catch (CredentialRevokedException e) {
            throw e;
        } catch (JWTVerificationException e) {
            sseEmitterStore.sendValidationFailed(state, "SIGNATURE_INVALID", "VP signature verification failed: " + e.getMessage());
            throw e;
        } catch (Exception e) {
            sseEmitterStore.sendValidationFailed(state, "VALIDATION_ERROR", "VP validation failed: " + e.getMessage());
            throw e;
        }
    }

    private JsonNode verifySdJwtPresentation(String state, String presentation, String cachedVpNonce, Set<String> scopes) {
        // SD-JWT VC path: nonce/aud validation is done inside KB-JWT verification
        // OID4VP Final 1.0: aud MUST be client_id. Use DID key as primary expected audience.
        String expectedAud = cryptoComponent.getClientId();
        SdJwtVerificationResult result = sdJwtVerificationService.verifyPresentation(
                presentation, expectedAud, cachedVpNonce);
        JsonNode credentialJson = objectMapper.valueToTree(result.resolvedClaims());
        log.info("SD-JWT VC validated successfully. vct={}", result.vct());

        validateSdJwtSchema(credentialJson, result.vct(), scopes);

        // Check revocation via Token Status List (status.status_list)
        try {
            validateSdJwtRevocationStatus(result.resolvedClaims());
        } catch (CredentialRevokedException e) {
            sseEmitterStore.sendValidationFailed(state, "CREDENTIAL_REVOKED", "The credential has been revoked");
            throw e;
        }
        return credentialJson;
    }

    private void validateSdJwtSchema(JsonNode credentialJson, String vct, Set<String> scopes) {
        Set<String> requestedClaims = dcqlProfileResolver.resolve(String.join(" ", scopes)).requestedTopLevelClaims(vct);
        ValidationResult schemaResult = credentialValidator.validate(credentialJson, requestedClaims);
        if (!schemaResult.valid()) {
            throw new CredentialSchemaValidationException(
                    "Credential schema validation failed for type '" + schemaResult.credentialType()
                            + "': " + String.join("; ", schemaResult.errors()));
        }
    }

    private JsonNode verifyJwtPresentation(String state, String presentation, String cachedVpNonce) {
        validateVpTokenNonceAndAudience(presentation, state, cachedVpNonce);
        try {
            vpService.verifyVerifiablePresentation(presentation);
        } catch (CredentialRevokedException e) {
            sseEmitterStore.sendValidationFailed(state, "CREDENTIAL_REVOKED", "The credential has been revoked");
            throw e;
        }
        JsonNode credentialJson = vpService.extractCredentialFromVerifiablePresentationAsJsonNode(presentation);
        log.info("JWT VP Token validated successfully");
        return credentialJson;
    }

    /** @return the credential_configuration_id the credential was dispatched to */
    private String dispatchCredential(String state, JsonNode credentialJson) {
        try {
            DispatchDecision dispatchDecision = credentialSchemaDispatcher.dispatch(credentialJson);
            return dispatchDecision.credentialConfigurationId();
        } catch (LegacyFormatSunsetClosedException | BumpedFormatTemporarilyDisabledException
                 | UnknownCredentialFormatException e) {
            sseEmitterStore.sendValidationFailed(state, "FORMAT_GATED", e.getMessage());
            throw e;
        }
    }

    private void requireEssentialLevel(String state, OAuth2AuthorizationRequest login, AssuranceLevel acr) {
        Map<String, Object> parameters = login.getAdditionalParameters();
        if (!Boolean.TRUE.equals(parameters.get(ACR_ESSENTIAL))
                || !(parameters.get(ACR_REQUESTED) instanceof String requested)) {
            return;
        }
        Optional<AssuranceLevel> required = AssuranceLevel.fromAcrValue(requested);
        if (required.isEmpty() || (acr != null && acr.satisfies(required.get()))) {
            return;
        }
        log.warn("event=wallet_login_level_not_met clientId={} required={} acr={}",
                sanitize(login.getClientId()), required.get().acrValue(), acr == null ? null : acr.acrValue());
        sseEmitterStore.sendValidationFailed(state, "LEVEL_NOT_MET",
                "The credential does not meet the level the application requires");
        throw new LevelNotMetException("The credential does not meet the essential level of the login");
    }

    private CredentialAuthentication credentialAuthentication(JsonNode credentialJson, Set<String> scopes, Instant authTime) {
        return new CredentialAuthentication(credentialJson,
                dcqlProfileResolver.assuranceLevelOf(scopes, credentialJson).orElse(null), authTime);
    }

    private AuthResponseResult issueCodeForVerifiedLogin(String state, OAuth2AuthorizationRequest oAuth2AuthorizationRequest,
                                                         CredentialAuthentication authentication) {
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(oAuth2AuthorizationRequest.getClientId());

        if (registeredClient == null) {
            sseEmitterStore.sendValidationFailed(state, "UNAUTHORIZED_CLIENT", "Client not found or not authorized");
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }
        return issueCodeForLogin(state, oAuth2AuthorizationRequest, registeredClient, authentication);
    }

    @Override
    public Optional<AuthResponseResult> issueCodeForCertificateLogin(String state, String tenant,
                                                                     CertificateAuthentication authentication) {
        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.remove(state);
        if (login == null) {
            return Optional.empty();
        }
        Map<String, Object> parameters = login.getAdditionalParameters();
        if (!Objects.equals(parameters.get(AUTHORIZE_TENANT), tenant)
                || !(parameters.get(EXPIRATION) instanceof Number expiration)
                || Instant.now().getEpochSecond() >= expiration.longValue()) {
            log.warn("event=certificate_login_not_open clientId={}", sanitize(login.getClientId()));
            return Optional.empty();
        }
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(login.getClientId());
        if (registeredClient == null) {
            log.warn("event=certificate_login_client_not_found clientId={}", sanitize(login.getClientId()));
            return Optional.empty();
        }
        return Optional.of(issueCodeForLogin(state, login, registeredClient, authentication));
    }

    private AuthResponseResult issueCodeForLogin(String state, OAuth2AuthorizationRequest oAuth2AuthorizationRequest,
                                                 RegisteredClient registeredClient, AuthenticationResult authentication) {
        String redirectUri = oAuth2AuthorizationRequest.getRedirectUri();
        var addl = oAuth2AuthorizationRequest.getAdditionalParameters();
        IssuedCode issuedCode = issueAuthorizationCode(new CodeIssuance(
                registeredClient,
                redirectUri,
                oAuth2AuthorizationRequest.getScopes(),
                state,
                (String) addl.get(PkceParameterNames.CODE_CHALLENGE),
                (String) addl.get(PkceParameterNames.CODE_CHALLENGE_METHOD),
                (String) addl.get(NONCE),
                authentication,
                // issuer resolved at /authorize (cached with the request), not the host of this call
                oAuth2AuthorizationRequest.getAuthorizationUri(),
                addl.get(AUDIT_CORRELATION_ID) instanceof String correlationId ? correlationId : UUID.randomUUID().toString(),
                SessionOrigin.of(authentication)
        ));

        // SEC-O2: Log redirect target without full authorization code.
        log.info("Authorization code issued for redirect_uri: {}", sanitize(redirectUri));

        // EUD-252: the success redirect is NOT pushed over SSE here any more. The caller routes
        // the browser — directly to the RP, or first through the browser-bound SSO close step.
        Object browserBindingHash = addl.get(BROWSER_BINDING_HASH);
        return new AuthResponseResult(
                authentication,
                issuedCode.redirectUrl(),
                redirectUri,
                state,
                registeredClient.getClientId(),
                issuedCode.code(),
                browserBindingHash instanceof String hash ? hash : null,
                oAuth2AuthorizationRequest.getAuthorizationUri()
        );
    }

    @Override
    public String issueCodeForReusedSession(
            String clientId,
            String redirectUri,
            Set<String> scopes,
            String state,
            String codeChallenge,
            String codeChallengeMethod,
            String nonce,
            AuthenticationResult authentication,
            String issuer,
            String correlationId
    ) {
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(clientId);
        if (registeredClient == null) {
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }
        AuthenticationResult reused = authentication instanceof CredentialAuthentication credential && credential.acr() == null
                ? credentialAuthentication(credential.credential(), scopes, credential.authTime())
                : authentication;
        IssuedCode issuedCode = issueAuthorizationCode(new CodeIssuance(
                registeredClient, redirectUri, scopes, state, codeChallenge, codeChallengeMethod, nonce,
                reused, issuer, correlationId, SessionOrigin.SSO_REUSE));
        log.info("SSO reuse: authorization code issued directly, method={}", reused.method().value());
        return issuedCode.redirectUrl();
    }

    @Override
    public AuthResponseResult handleWalletError(String state, String walletError, String tenant) {
        OAuth2AuthorizationRequest login = consumeCachedRequest(state, tenant);
        checkLoginNotExpired(state, login);
        String error = RP_ERROR_CODES.contains(walletError) ? walletError : OAuth2ErrorCodes.ACCESS_DENIED;
        log.info("event=wallet_error_response clientId={} error={}", sanitize(login.getClientId()), error);
        Object browserBindingHash = login.getAdditionalParameters().get(BROWSER_BINDING_HASH);
        return new AuthResponseResult(
                null,
                AuthorizationResponseUri.error(login.getRedirectUri(), error, WALLET_ERROR_DESCRIPTION, state,
                        login.getAuthorizationUri()),
                login.getRedirectUri(),
                state,
                login.getClientId(),
                null,
                browserBindingHash instanceof String hash ? hash : null,
                login.getAuthorizationUri());
    }

    @Override
    public void revokeAuthorizationCode(String code) {
        if (code == null || code.isBlank()) {
            return;
        }
        OAuth2Authorization authorization =
                oAuth2AuthorizationService.findByToken(code, new OAuth2TokenType(OAuth2ParameterNames.CODE));
        if (authorization != null) {
            oAuth2AuthorizationService.remove(authorization);
        }
        // CustomTokenRequestConverter reads this entry first — without it the code is unusable.
        cacheStoreForAuthorizationCodeData.delete(code);
        log.info("Authorization code revoked before redemption");
    }

    /** Inputs of {@link #issueAuthorizationCode}: who gets the code, for what, and with which proof bindings. */
    private record CodeIssuance(
            RegisteredClient registeredClient,
            String redirectUri,
            Set<String> scopes,
            String state,
            String codeChallenge,
            String codeChallengeMethod,
            String nonce,
            AuthenticationResult authentication,
            String issuer,
            String correlationId,
            SessionOrigin sessionOrigin
    ) {
    }

    /** A freshly issued authorization code and the {@code redirectUri?code=...&state=...&iss=...} URL carrying it. */
    private record IssuedCode(String code, String redirectUrl) {
        @Override
        public String toString() {
            return "IssuedCode[redacted]";
        }
    }

    /**
     * Generates a fresh authorization code, builds the {@code redirectUri?code=...&state=...&iss=...} URL,
     * then registers the {@link OAuth2Authorization} (needed at the token endpoint) and caches the
     * {@link AuthorizationCodeData} for {@code TokenGenerationWorkflow} to read the authentication from.
     * Shared by the VP-validated establishment path ({@link #handleAuthResponse}) and the SSO-reuse
     * path ({@link #issueCodeForReusedSession}) — the only difference between them is where
     * the credential comes from (freshly verified VP vs. cached establishment snapshot).
     */
    private IssuedCode issueAuthorizationCode(CodeIssuance issuance) {
        RegisteredClient registeredClient = issuance.registeredClient();
        String redirectUri = issuance.redirectUri();
        Set<String> scopes = grantedScopes(issuance);
        String state = issuance.state();
        String codeChallenge = issuance.codeChallenge();
        String codeChallengeMethod = issuance.codeChallengeMethod();
        String nonce = issuance.nonce();
        Instant issueTime = Instant.now();

        // SEC-S9: Authorization codes must not be logged in full.
        String code = UUID.randomUUID().toString();
        // Built before anything is saved or cached: a redirect_uri it cannot be built on
        // (IllegalArgumentException) must not leave an orphan authorization code behind.
        String redirectUrl = AuthorizationResponseUri.success(redirectUri, code, state, issuance.issuer());
        log.info("Authorization code generated: {}...", code.substring(0, 8));

        Instant expirationTime = issueTime.plus(backendConfig.getAccessTokenExpirationSeconds(), ChronoUnit.SECONDS);

        // Spring Authorization Server's OWN stock OAuth2AuthorizationCodeAuthenticationProvider
        // (still in the token-endpoint provider chain alongside CustomAuthenticationProvider) runs
        // its internal CodeVerifierAuthenticator on every authorization_code grant for a PKCE client,
        // and that reads this attribute directly off the OAuth2Authorization — NOT just the
        // codeChallenge/codeChallengeMethod attributes above (those are for CustomAuthenticationProvider's
        // own check). Omitting it throws a raw NPE deep inside Spring's PKCE validator instead of a
        // clean OAuth2 error, for every single authorization_code exchange, not just SSO reuse.
        Map<String, Object> requestAdditionalParameters = new HashMap<>();
        if (org.springframework.util.StringUtils.hasText(nonce)) {
            requestAdditionalParameters.put(NONCE, nonce);
        }
        if (org.springframework.util.StringUtils.hasText(codeChallenge)) {
            requestAdditionalParameters.put(PkceParameterNames.CODE_CHALLENGE, codeChallenge);
        }
        if (org.springframework.util.StringUtils.hasText(codeChallengeMethod)) {
            requestAdditionalParameters.put(PkceParameterNames.CODE_CHALLENGE_METHOD, codeChallengeMethod);
        }
        OAuth2AuthorizationRequest authorizationRequest = OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri(backendConfig.getUrl())
                .clientId(registeredClient.getClientId())
                .redirectUri(redirectUri)
                .scopes(scopes)
                .state(state)
                .additionalParameters(requestAdditionalParameters)
                .build();

        // A unique id per authorization, NOT registeredClient.getId(): that static value is the
        // same for every login of this client, so InMemoryOAuth2AuthorizationService.save() would
        // overwrite one login's code/attributes every time another concurrent login (or SSO reuse)
        // of the same client issues its own code — silently breaking the earlier login's exchange.
        OAuth2Authorization.Builder authBuilder = OAuth2Authorization.withRegisteredClient(registeredClient)
                .id(UUID.randomUUID().toString())
                .principalName(registeredClient.getClientId())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .token(new OAuth2AuthorizationCode(code, issueTime, expirationTime))
                .attribute(OAuth2ParameterNames.CLIENT_ID, registeredClient.getClientId())
                .attribute(OAuth2ParameterNames.REDIRECT_URI, redirectUri)
                .attribute(OAuth2ParameterNames.SCOPE, String.join(" ", scopes))
                .attribute(OAuth2AuthorizationRequest.class.getName(), authorizationRequest);

        if (org.springframework.util.StringUtils.hasText(codeChallenge)) {
            authBuilder.attribute(PkceParameterNames.CODE_CHALLENGE, codeChallenge);
        }
        if (org.springframework.util.StringUtils.hasText(codeChallengeMethod)) {
            authBuilder.attribute(PkceParameterNames.CODE_CHALLENGE_METHOD, codeChallengeMethod);
        }

        OAuth2Authorization authorization = authBuilder.build();
        oAuth2AuthorizationService.save(authorization);

        log.info("OAuth2Authorization generated");

        AuthorizationCodeData.AuthorizationCodeDataBuilder authCodeDataBuilder = AuthorizationCodeData.builder()
                .state(state)
                .authentication(issuance.authentication())
                .oAuth2Authorization(authorization)
                .requestedScopes(scopes)
                .clientNonce(nonce)
                .correlationId(issuance.correlationId())
                .sessionOrigin(issuance.sessionOrigin());

        cacheStoreForAuthorizationCodeData.add(code, authCodeDataBuilder.build());

        return new IssuedCode(code, redirectUrl);
    }

    private static Set<String> grantedScopes(CodeIssuance issuance) {
        if (!(issuance.authentication() instanceof CertificateAuthentication)) {
            return issuance.scopes();
        }
        Set<String> registered = issuance.registeredClient().getScopes();
        Set<String> requested = new LinkedHashSet<>();
        issuance.scopes().forEach(scope -> requested.addAll(List.of(scope.trim().split("\\s+"))));
        requested.remove("");
        Set<String> granted = new LinkedHashSet<>(requested);
        granted.retainAll(registered);
        if (granted.size() < requested.size()) {
            List<String> dropped = requested.stream().filter(scope -> !registered.contains(scope)).sorted().toList();
            log.warn("event=certificate_login_scope_not_registered clientId={} dropped={}",
                    sanitize(issuance.registeredClient().getClientId()), sanitize(String.join(" ", dropped)));
        }
        return granted;
    }

    private boolean isSdJwt(String token) {
        return token != null && token.contains("~");
    }

    /**
     * Extracts the VP token from a possible DCQL format.
     * DCQL vp_token is a JSON object keyed by credential query IDs, e.g.:
     * { "lear_jwt_vc": ["eyJ..."] }
     * Legacy vp_token is a direct JWT or SD-JWT string.
     */
    private String extractVpTokenFromPossibleDcql(String decoded) {
        String trimmed = decoded.trim();
        if (trimmed.startsWith("{")) {
            try {
                JsonNode dcqlVpToken = objectMapper.readTree(trimmed);
                // Iterate entries and take the first VP token found
                var fields = dcqlVpToken.fields();
                while (fields.hasNext()) {
                    var entry = fields.next();
                    JsonNode value = entry.getValue();
                    if (value.isArray() && !value.isEmpty()) {
                        String token = value.get(0).asText();
                        log.info("Extracted VP token from DCQL format, credential query id: {}", entry.getKey());
                        return token;
                    } else if (value.isTextual()) {
                        log.info("Extracted VP token from DCQL format, credential query id: {}", entry.getKey());
                        return value.asText();
                    }
                }
                throw new JWTParsingException("DCQL vp_token JSON object contains no entries");
            } catch (Exception e) {
                if (e instanceof JWTParsingException) throw (JWTParsingException) e;
                throw new JWTParsingException("Failed to parse DCQL vp_token: " + e.getMessage());
            }
        }
        // Legacy format: direct JWT or SD-JWT string
        return trimmed;
    }

    /**
     * Validates revocation status for SD-JWT credentials using Token Status List.
     * SD-JWT credentials embed status as: { "status": { "status_list": { "uri": "...", "idx": N } } }
     * Non-blocking: if the status list endpoint is unreachable, log a warning and proceed.
     */
    @SuppressWarnings("unchecked")
    private void validateSdJwtRevocationStatus(Map<String, Object> resolvedClaims) {
        Object statusObj = resolvedClaims.get("status");
        if (!(statusObj instanceof Map<?, ?> statusMap)) {
            log.debug("No 'status' block in SD-JWT claims; skipping revocation check");
            return;
        }

        Object statusListObj = statusMap.get("status_list");
        if (!(statusListObj instanceof Map<?, ?> statusListMap)) {
            log.debug("No 'status_list' in status block; skipping revocation check");
            return;
        }

        String uri = statusListMap.get("uri") instanceof String s ? s : null;
        Object idxObj = statusListMap.get("idx");
        String idx = idxObj != null ? String.valueOf(idxObj) : null;

        if (uri == null || uri.isBlank() || idx == null) {
            log.debug("Incomplete status_list (uri={}, idx={}); skipping revocation check", uri, idx);
            return;
        }

        log.debug("Token Status List detected: uri={}, idx={}", uri, idx);

        CredentialStatusVerifier verifier = credentialStatusVerifiers.stream()
                .filter(v -> v.supports("TokenStatusListEntry"))
                .findFirst()
                .orElse(null);

        // SEC-O3: Fail-closed — reject if no verifier is available for revocation check.
        if (verifier == null) {
            throw new CredentialRevokedException(
                    "Cannot verify SD-JWT revocation: no CredentialStatusVerifier registered for TokenStatusListEntry");
        }

        // SEC-S2: Fail-closed — if revocation status cannot be determined, reject the credential.
        boolean revoked = verifier.isRevoked(uri, idx, "revocation");
        if (revoked) {
            throw new CredentialRevokedException("SD-JWT credential is revoked (Token Status List uri=" + uri + ", idx=" + idx + ")");
        }
        log.info("SD-JWT credential is not revoked");
    }

    private void validateVpTokenNonceAndAudience(String decodedVpToken, String state, String cachedNonce) {
        if (state == null || state.isBlank()) {
            throw new JWTClaimMissingException("The 'state' claim is missing in the VP token.");
        }
        try {
            SignedJWT vpSignedJWT = SignedJWT.parse(decodedVpToken);
            String vpNonce = vpSignedJWT.getJWTClaimsSet().getClaim(NONCE).toString();
            if (vpNonce == null || vpNonce.isBlank()) {
                throw new JWTClaimMissingException("The 'nonce' claim is missing in the VP token.");
            }
            if (cachedNonce == null) {
                throw new JWTClaimMissingException("No nonce found in cache for state=" + state);
            }
            if (!vpNonce.equals(cachedNonce)) {
                throw new JWTClaimMissingException("VP nonce does not match the cached nonce for the given state.");
            }
            List<String> audiences = vpSignedJWT.getJWTClaimsSet().getAudience();
            if (audiences == null || audiences.isEmpty()) {
                throw new JWTClaimMissingException("The 'aud' claim is missing in the VP token.");
            }
            // OID4VP Final 1.0: aud MUST be client_id. Accept both x509_hash/DID client_id and backend URL for backwards compatibility.
            String expectedClientId = cryptoComponent.getClientId();
            String expectedUrl = backendConfig.getUrl();
            log.debug("VP aud validation: expectedClientId={}, expectedUrl={}, received={}", expectedClientId, expectedUrl,
                    sanitize(String.valueOf(audiences)));
            if (!audiences.contains(expectedClientId) && !audiences.contains(expectedUrl)) {
                throw new JWTClaimMissingException("The 'aud' claim in the VP token does not match the verifier client_id or URL.");
            }
            log.debug("Validated VP nonce: received={}, cached={}, audience={}", sanitize(vpNonce), cachedNonce,
                    sanitize(String.valueOf(audiences)));
        } catch (ParseException e) {
            throw new JWTParsingException("Failed to parse the VP JWT or extract claims.");
        }
    }

}