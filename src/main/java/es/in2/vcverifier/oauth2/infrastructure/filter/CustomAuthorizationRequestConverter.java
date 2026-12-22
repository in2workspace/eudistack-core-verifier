package es.in2.vcverifier.oauth2.infrastructure.filter;

import com.nimbusds.jose.Payload;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jwt.SignedJWT;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.domain.util.AuthorizationResponseUri;
import es.in2.vcverifier.shared.domain.util.OriginNormalizer;
import es.in2.vcverifier.shared.domain.util.SafeUrlValidator;
import es.in2.vcverifier.oauth2.domain.exception.UnsupportedEssentialLevelException;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationContext;
import es.in2.vcverifier.oauth2.domain.model.OidcPrompt;
import es.in2.vcverifier.oauth2.domain.model.RequestedAssuranceLevel;
import es.in2.vcverifier.oauth2.application.workflow.WalletLoginWorkflow;
import es.in2.vcverifier.oauth2.domain.service.LoginMethodsResolver;
import es.in2.vcverifier.verifier.domain.exception.InvalidScopeException;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.shared.domain.model.LoginMethod;
import es.in2.vcverifier.shared.domain.port.AuditTrailPort;
import es.in2.vcverifier.sso.domain.model.SsoTtlRange;
import es.in2.vcverifier.shared.crypto.DIDService;
import es.in2.vcverifier.shared.crypto.JWTService;
import es.in2.vcverifier.shared.config.TenantDomainFilter;
import es.in2.vcverifier.sso.infrastructure.web.SsoBrowserBindingCookie;
import es.in2.vcverifier.verifier.application.workflow.AuthorizationRequestBuildWorkflow;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import es.in2.vcverifier.verifier.domain.port.TenantLoginMethodsPort;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import io.micrometer.common.util.StringUtils;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.security.oauth2.core.endpoint.PkceParameterNames;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContext;
import org.springframework.security.oauth2.server.authorization.context.AuthorizationServerContextHolder;
import org.springframework.security.web.authentication.AuthenticationConverter;

import java.io.IOException;
import java.math.BigDecimal;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

import static es.in2.vcverifier.shared.domain.util.Constants.ACCESS_PROFILE;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_ESSENTIAL;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_REQUESTED;
import static es.in2.vcverifier.shared.domain.util.Constants.AUDIT_CORRELATION_ID;
import static es.in2.vcverifier.shared.domain.util.Constants.AUTHORIZE_TENANT;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_SETTING_LOGIN_METHODS;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_METHODS;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;
import static es.in2.vcverifier.shared.domain.util.Constants.UNMET_AUTHENTICATION_REQUIREMENTS;
import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_ID;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_SETTING_LOGIN_PAGE_URI;
import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.INTERACTION_REQUIRED;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_REQUIRED;
import static es.in2.vcverifier.shared.domain.util.Constants.REQUEST_URI;
import static es.in2.vcverifier.shared.domain.util.Constants.SCOPE;
import static es.in2.vcverifier.shared.domain.util.Constants.STATE_MAX_LENGTH;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.rootCauseName;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.sanitize;
import static org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames.NONCE;

@Slf4j
@RequiredArgsConstructor
public class CustomAuthorizationRequestConverter implements AuthenticationConverter {

    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(30);
    private static final String SSO_COOKIE_PREFIX = "__Secure-sso-";
    private static final String MAX_AGE_PARAMETER = "max_age";
    private static final String PROMPT_PARAMETER = "prompt";
    private static final String ACCESS_PROFILE_PARAMETER = "access_profile";
    private static final String PROMPT_NONE_COMBINED_DESCRIPTION = "prompt=none cannot be combined with other values";
    private static final String PROMPT_NOT_A_STRING_DESCRIPTION = "prompt must be a string";
    private static final String MAX_AGE_INVALID_DESCRIPTION = "max_age must be a non-negative integer";
    private static final String STATE_TOO_LONG_DESCRIPTION = "state must not exceed " + STATE_MAX_LENGTH + " characters";
    private static final String ACR_VALUES_PARAMETER = "acr_values";
    private static final String CLAIMS_PARAMETER = "claims";
    private static final String ACR_VALUES_NOT_A_STRING_DESCRIPTION = "acr_values must be a string";
    private static final String CLAIMS_INVALID_DESCRIPTION = "claims must be a valid claims request";
    private static final String UNMET_AUTHENTICATION_REQUIREMENTS_DESCRIPTION = "no login method meets the requested authentication requirements";
    private static final String NO_ATTESTATION_REQUESTED_DESCRIPTION = "the requested scopes ask for no attestation the wallet can present";
    private static final List<LoginMethod> WALLET_ONLY = List.of(LoginMethod.WALLET);
    private static final Pattern DIGITS = Pattern.compile("\\d+");
    private static final BigDecimal MAX_AGE_LIMIT = BigDecimal.valueOf(SsoTtlRange.MAX_ABSOLUTE.toSeconds());
    private static final String LOGIN_REQUIRED_DESCRIPTION = "prompt=none: end-user authentication is required";
    private static final String INTERACTION_REQUIRED_DESCRIPTION = "prompt=none: end-user interaction is required";

    private final DIDService didService;
    private final JWTService jwtService;
    private final CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    private final BackendConfig backendConfig;
    private final RegisteredClientRepository registeredClientRepository;
    private final boolean isNonceRequiredOnFapiProfile;
    private final long loginSelectionTimeoutSeconds;
    private final HttpClient httpClient;
    private final AuthorizationRequestBuildWorkflow authorizationRequestBuildWorkflow;
    private final SafeUrlValidator safeUrlValidator;
    private final ReuseSsoSessionWorkflow reuseSsoSessionWorkflow;
    private final SsoBrowserBindingCookie ssoBrowserBindingCookie;
    private final TenantLoginMethodsPort tenantLoginMethodsPort;
    private final DcqlProfileResolver dcqlProfileResolver;
    private final WalletLoginWorkflow walletLoginWorkflow;
    private final AuditTrailPort auditTrailPort;
    private final LoginMethodsResolver loginMethodsResolver = new LoginMethodsResolver();

    @Override
    public Authentication convert(HttpServletRequest request) {
        log.info("CustomAuthorizationRequestConverter.convert");
        String auditCorrelationId = UUID.randomUUID().toString();
        return auditTrailPort.withCorrelationId(auditCorrelationId, () -> convert(request, auditCorrelationId));
    }

    private Authentication convert(HttpServletRequest request, String auditCorrelationId) {

        String portalUrl = resolvePortalUrlFromRequest(request);
        String originalRequestURL = getFullRequestUrl(request);
        String contextPath = request.getContextPath();

        String requestUri = request.getParameter(REQUEST_URI);
        String clientId = request.getParameter(OAuth2ParameterNames.CLIENT_ID);
        String state = request.getParameter(OAuth2ParameterNames.STATE);
        String scope = request.getParameter(OAuth2ParameterNames.SCOPE);
        String redirectUri = request.getParameter(OAuth2ParameterNames.REDIRECT_URI);
        String clientNonce = request.getParameter(NONCE);
        String codeChallenge = request.getParameter(PkceParameterNames.CODE_CHALLENGE);
        String codeChallengeMethod = request.getParameter(PkceParameterNames.CODE_CHALLENGE_METHOD);
        AuthorizationContext authorizationContext = AuthorizationContext.builder()
                .requestUri(requestUri)
                .state(state)
                .originalRequestURL(originalRequestURL)
                .redirectUri(redirectUri)
                .clientNonce(clientNonce)
                .codeChallenge(codeChallenge)
                .codeChallengeMethod(codeChallengeMethod)
                .scope(scope)
                .portalUrl(portalUrl)
                .contextPath(contextPath)
                .accessProfile(request.getParameter(ACCESS_PROFILE_PARAMETER))
                .issuer(resolveIssuer())
                .auditCorrelationId(auditCorrelationId)
                .build();

        RegisteredClient registeredClient = registeredClientRepository.findByClientId(clientId);
        if (registeredClient == null) {
            log.error("Unauthorized client: Client with ID {} not found.", sanitize(clientId));
            throw new OAuth2AuthenticationException(OAuth2ErrorCodes.UNAUTHORIZED_CLIENT);
        }

        // Case 1: Standard OIDC authorization request without a signed JWT object
        if (requestUri == null && request.getParameter("request") == null) {
            log.info("Processing an authorization request without a signed JWT object.");
            return handleOIDCStandardRequest(authorizationContext, request, registeredClient);
        }

        // Case 2: FAPI authorization request with a signed JWT object
        return handleFAPIRequest(authorizationContext, request, registeredClient);
    }

    /**
     * RFC 9207 {@code iss}: the issuer Spring Authorization Server resolved for this request, i.e. the
     * one its discovery document advertises for this host (no issuer is configured, it is derived
     * from the request). {@link BackendConfig#getUrl()} derives the same
     * {@code scheme://host[:port]/context-path} and only serves when no server context is bound.
     */
    private String resolveIssuer() {
        AuthorizationServerContext context = AuthorizationServerContextHolder.getContext();
        return context != null && context.getIssuer() != null ? context.getIssuer() : backendConfig.getUrl();
    }

    /** Tenant resolved at /authorize + browser binding. */
    private record LoginBinding(String tenant, String browserBindingHash) {
    }

    private LoginBinding bindLogin(HttpServletRequest request) {
        return new LoginBinding(TenantDomainFilter.getCurrentTenant(request),
                ssoBrowserBindingCookie.bind(request));
    }

    /**
     * OIDC Core 1.0 §3.1.2.1 + EUD-300 FR-03/FR-05: decides whether the tenant SSO session is reused.
     * Must only be called once the request is fully validated (client, redirect_uri, and for JAR the
     * request object signature and claims): every redirect thrown here goes to {@code ctx.redirectUri()}.
     *
     * <ul>
     *   <li>{@code login} → no reuse, the caller continues to the QR flow.</li>
     *   <li>{@code none} → ALLOWED redirects with the code; otherwise {@code login_required} /
     *       {@code interaction_required}, never UI.</li>
     *   <li>absent (or only unsupported values) → ALLOWED redirects with the code; any other outcome
     *       returns and the caller continues to the QR flow.</li>
     * </ul>
     *
     * <p>Returns normally only when the caller must continue to the OID4VP/QR flow.
     */
    private void attemptSsoReuse(HttpServletRequest request, AuthorizationContext authorizationContext,
                                 RegisteredClient registeredClient, AuthenticationParameters parameters) {
        OidcPrompt prompt = parameters.prompt();
        String clientId = registeredClient.getClientId();
        if (prompt.requiresLogin()) {
            log.debug("event=sso_reuse_skipped clientId={} reason=prompt_login", clientId);
            return;
        }
        String tenant = TenantDomainFilter.getCurrentTenant(request);
        if (tenant == null || tenant.isBlank()) {
            if (prompt.isNone()) {
                throw oidcErrorRedirect(LOGIN_REQUIRED, LOGIN_REQUIRED_DESCRIPTION, authorizationContext);
            }
            return;
        }
        AuthorizationContext ctx = reuseContext(authorizationContext, registeredClient, parameters);

        ReuseSsoSessionWorkflow.Result result = prompt.isNone()
                ? reuseSsoSession(request, ctx, tenant, clientId)
                : reuseSsoSessionOrNull(request, ctx, tenant, clientId);
        ReuseSsoSessionWorkflow.Result.Status status = result != null ? result.status() : null;
        if (status == ReuseSsoSessionWorkflow.Result.Status.ALLOWED) {
            throwSsoReuseRedirect(result.redirectUrl());
        }
        if (prompt.isNone()) {
            if (status == ReuseSsoSessionWorkflow.Result.Status.INTERACTION_REQUIRED) {
                throw oidcErrorRedirect(INTERACTION_REQUIRED, INTERACTION_REQUIRED_DESCRIPTION, ctx);
            }
            throw oidcErrorRedirect(LOGIN_REQUIRED, LOGIN_REQUIRED_DESCRIPTION, ctx);
        }
        log.debug("event=sso_reuse_skipped tenant={} clientId={} reason={}", tenant, clientId,
                status != null ? status : "reuse_failed");
    }

    private AuthorizationContext reuseContext(AuthorizationContext authorizationContext,
                                              RegisteredClient registeredClient, AuthenticationParameters parameters) {
        List<LoginMethod> clientLoginMethods = clientLoginMethods(registeredClient);
        boolean attestationScopes = dcqlProfileResolver.requestsAttestation(scopesOf(authorizationContext.scope()));
        // The reuse path issues a code without building an OID4VP request, so the scope check that
        // buildAuthorizationRequest does for the QR path has to run here first. A client that offers
        // the certificate may ask for no attestation at all.
        if (attestationScopes || !clientLoginMethods.contains(LoginMethod.X509)) {
            try {
                authorizationRequestBuildWorkflow.validateScope(authorizationContext.scope());
            } catch (InvalidScopeException _) {
                log.info("event=authorize_no_attestation_requested clientId={}", registeredClient.getClientId());
                throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_SCOPE, NO_ATTESTATION_REQUESTED_DESCRIPTION,
                        authorizationContext);
            }
        }
        RequestedAssuranceLevel requestedLevel = parameters.requestedLevel();
        return authorizationContext.toBuilder()
                .maxAge(parameters.maxAge())
                .loginMethods(clientLoginMethods)
                .essentialLevel(requestedLevel != null && requestedLevel.essential() ? requestedLevel.level() : null)
                .attestationScopes(attestationScopes)
                .build();
    }

    private ReuseSsoSessionWorkflow.Result reuseSsoSession(HttpServletRequest request, AuthorizationContext ctx,
                                                           String tenant, String clientId) {
        String cookieValue = extractCookieValue(request, SSO_COOKIE_PREFIX + tenant);
        // EUDISTACK-548: mirrors the sso_cookie_issued log — lets us see, side by side, whether the
        // exact cookie this request expected was ever actually presented by the browser. Cookie
        // value itself is never logged, only whether one was found.
        log.debug("event=sso_cookie_lookup tenant={} expectedCookieName={} found={}",
                tenant, SSO_COOKIE_PREFIX + tenant, cookieValue != null);
        return reuseSsoSessionWorkflow.reuse(tenant, cookieValue, ctx, clientId, ctx.auditCorrelationId());
    }

    /**
     * Without {@code prompt}, reuse is only an optimisation over the normal login: an unexpected
     * failure while trying it must not break a login that would otherwise succeed, so it falls back
     * to the QR flow (fail-safe: no code is issued).
     */
    private ReuseSsoSessionWorkflow.Result reuseSsoSessionOrNull(HttpServletRequest request, AuthorizationContext ctx,
                                                                 String tenant, String clientId) {
        try {
            return reuseSsoSession(request, ctx, tenant, clientId);
        } catch (RuntimeException e) {
            // Class names only at WARN: a raw driver/JDBC exception (or one in its cause chain) may
            // carry SQL or constraint detail, e.g. a session id, in its message. The throwable goes
            // to DEBUG so a persistent reuse failure (cipher key, DB, bug) stays debuggable.
            log.warn("event=sso_reuse_failed tenant={} clientId={} error={} rootCause={}", tenant, clientId,
                    e.getClass().getSimpleName(), rootCauseName(e));
            log.debug("event=sso_reuse_failed tenant={} clientId={}", tenant, clientId, e);
            return null;
        }
    }

    /**
     * ALLOWED reuse: the code was already issued by ReuseSsoSessionWorkflow — redirect straight to
     * the RP with it, same mechanism throwRedirectAuthentication uses for the QR-page redirect
     * (an "error" whose uri is really just the next hop, not a real OAuth failure).
     */
    private void throwSsoReuseRedirect(String redirectUrl) {
        throw AuthorizationRedirectException.toClientWithCode(redirectUrl);
    }

    /** OIDC error response to the client; {@code ctx.redirectUri()} must already be validated against the client. */
    private AuthorizationRedirectException oidcErrorRedirect(String errorCode, String errorDescription,
                                                             AuthorizationContext ctx) {
        String location = AuthorizationResponseUri.error(ctx.redirectUri(), errorCode, errorDescription,
                ctx.state(), ctx.issuer());
        return AuthorizationRedirectException.toClient(errorCode, errorDescription, location);
    }

    /** {@code prompt} and {@code max_age} of a validated request; {@code maxAge} null = absent or not enforceable. */
    private record AuthenticationParameters(OidcPrompt prompt, Long maxAge, RequestedAssuranceLevel requestedLevel) {
    }

    /**
     * OIDC Core 1.0 §3.1.2.1 / §3.1.2.6: parses {@code prompt} and {@code max_age} — query parameters
     * (plain) or request-object claims (JAR) — after checking the length of the query {@code state}
     * (EUD-363, {@link #validateStateLength}). A malformed value is answered with {@code invalid_request}
     * to {@code ctx.redirectUri()}, so this must only run once the request is validated (client,
     * redirect_uri, and for JAR the request-object signature), and it runs whatever the prompt: a
     * malformed request is malformed even with {@code prompt=login}.
     */
    private AuthenticationParameters parseAuthenticationParameters(Object rawPrompt, Object rawMaxAge,
                                                                   Object rawAcrValues, Object rawClaims,
                                                                   AuthorizationContext ctx, String clientId) {
        validateStateLength(ctx, clientId);
        return new AuthenticationParameters(parsePrompt(rawPrompt, ctx, clientId), parseMaxAge(rawMaxAge, ctx, clientId),
                parseRequestedLevel(rawAcrValues, rawClaims, ctx, clientId));
    }

    private RequestedAssuranceLevel parseRequestedLevel(Object rawAcrValues, Object rawClaims,
                                                        AuthorizationContext ctx, String clientId) {
        if (rawAcrValues != null && !(rawAcrValues instanceof String)) {
            log.warn("event=authorize_acr_invalid clientId={} reason=acr_values_not_a_string", clientId);
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, ACR_VALUES_NOT_A_STRING_DESCRIPTION, ctx);
        }
        try {
            return RequestedAssuranceLevel.from((String) rawAcrValues, toClaimsObject(rawClaims)).orElse(null);
        } catch (UnsupportedEssentialLevelException _) {
            log.info("event=authorize_unmet_authentication_requirements clientId={} reason=essential_acr_not_supported",
                    clientId);
            throw oidcErrorRedirect(UNMET_AUTHENTICATION_REQUIREMENTS, UNMET_AUTHENTICATION_REQUIREMENTS_DESCRIPTION, ctx);
        } catch (IllegalArgumentException | ParseException e) {
            log.warn("event=authorize_acr_invalid clientId={} reason={}", clientId, sanitize(e.getMessage()));
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, CLAIMS_INVALID_DESCRIPTION, ctx);
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> toClaimsObject(Object rawClaims) throws ParseException {
        if (rawClaims == null || (rawClaims instanceof String s && s.isBlank())) {
            return Map.of();
        }
        if (rawClaims instanceof String json) {
            return JSONObjectUtils.parse(json);
        }
        if (rawClaims instanceof Map<?, ?> map) {
            return (Map<String, Object>) map;
        }
        throw new IllegalArgumentException("claims must be a JSON object");
    }

    /**
     * EUD-363: the client's state is copied into the OID4VP request and comes back from the wallet to
     * /oid4vp/auth-response, which caps it at {@code STATE_MAX_LENGTH}. A longer one is
     * rejected here with {@code invalid_request}, so the login never reaches the login page only to
     * fail at the wallet's response. Same validated-request precondition as prompt and max_age.
     */
    private void validateStateLength(AuthorizationContext ctx, String clientId) {
        if (ctx.state() != null && ctx.state().length() > STATE_MAX_LENGTH) {
            log.warn("event=authorize_state_invalid clientId={} reason=too_long length={}", clientId,
                    ctx.state().length());
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, STATE_TOO_LONG_DESCRIPTION, ctx);
        }
    }

    private OidcPrompt parsePrompt(Object rawPrompt, AuthorizationContext ctx, String clientId) {
        if (rawPrompt != null && !(rawPrompt instanceof String)) {
            // JAR only: a query parameter is always a string.
            log.warn("event=authorize_prompt_invalid clientId={} reason=not_a_string type={}", clientId,
                    rawPrompt.getClass().getSimpleName());
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, PROMPT_NOT_A_STRING_DESCRIPTION, ctx);
        }
        OidcPrompt prompt = OidcPrompt.parse((String) rawPrompt);
        if (prompt.isInvalidNoneCombination()) {
            log.warn("event=authorize_prompt_invalid clientId={} reason=none_combined_with_other_values", clientId);
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, PROMPT_NONE_COMBINED_DESCRIPTION, ctx);
        }
        return prompt;
    }

    /**
     * FR-21/AC-09: OIDC {@code max_age}, in seconds, must be a non-negative integer. Accepted forms:
     * a string of decimal digits (query parameter, or JAR string claim) and, for JAR, a JSON number
     * with an integral value ({@code 300} or {@code 300.0}). Anything else — negative, fractional,
     * non-numeric, or another JSON type — is {@code invalid_request}. An absent or empty value is
     * absent (RFC 6749 §3.1).
     */
    private Long parseMaxAge(Object rawMaxAge, AuthorizationContext ctx, String clientId) {
        if (rawMaxAge == null || (rawMaxAge instanceof String s && s.isBlank())) {
            return null;
        }
        BigDecimal maxAge = toNonNegativeInteger(rawMaxAge);
        if (maxAge == null) {
            log.warn("event=authorize_max_age_invalid clientId={} type={} value={}", clientId,
                    rawMaxAge.getClass().getSimpleName(), sanitize(String.valueOf(rawMaxAge)));
            throw oidcErrorRedirect(OAuth2ErrorCodes.INVALID_REQUEST, MAX_AGE_INVALID_DESCRIPTION, ctx);
        }
        // W3 (review): an unbounded max_age (e.g. Long.MAX_VALUE) overflows
        // Instant.plusSeconds(...) in TenantSsoPolicy — ArithmeticException there would
        // surface as a 500 instead of login_required. Cap at the system's own max session
        // TTL: no session can ever be older than that anyway, so anything beyond it can
        // never actually force freshness and is treated the same as an absent max_age.
        if (maxAge.compareTo(MAX_AGE_LIMIT) > 0) {
            log.warn("event=sso_max_age_invalid reason=exceeds_max_ttl value={}", sanitize(String.valueOf(rawMaxAge)));
            return null;
        }
        return maxAge.longValue();
    }

    /**
     * The value of {@code raw} when it is a non-negative integer, else {@code null}. Kept as a
     * BigDecimal (never expanded to an integer) so a huge value like {@code 1e999999999} is only
     * compared against the cap, never materialised.
     */
    private static BigDecimal toNonNegativeInteger(Object raw) {
        if (raw instanceof String s) {
            String trimmed = s.trim();
            return DIGITS.matcher(trimmed).matches() ? new BigDecimal(trimmed) : null;
        }
        if (raw instanceof Number n) {
            try {
                BigDecimal value = new BigDecimal(n.toString());
                return value.signum() >= 0 && value.stripTrailingZeros().scale() <= 0 ? value : null;
            } catch (NumberFormatException e) {
                return null; // NaN / Infinity
            }
        }
        return null;
    }

    private String extractCookieValue(HttpServletRequest request, String cookieName) {
        Cookie[] cookies = request.getCookies();
        if (cookies == null) return null;
        for (Cookie c : cookies) {
            if (cookieName.equals(c.getName())) return c.getValue();
        }
        return null;
    }

    private Authentication handleFAPIRequest(AuthorizationContext authorizationContext,
                                             HttpServletRequest request,
                                             RegisteredClient registeredClient) {
        String jwt = retrieveJwtFromRequestUriOrRequest(
                authorizationContext.requestUri(), request, registeredClient, authorizationContext.originalRequestURL(),
                authorizationContext.portalUrl(), authorizationContext.contextPath());

        SignedJWT signedJwt = jwtService.parseJWT(jwt);

        validateOAuth2Parameters(registeredClient, authorizationContext.scope(), signedJwt,
                authorizationContext.originalRequestURL(), authorizationContext.portalUrl(), authorizationContext.contextPath());
        validateRedirectUri(registeredClient, authorizationContext.redirectUri(), signedJwt,
                authorizationContext.originalRequestURL(), authorizationContext.portalUrl(), authorizationContext.contextPath());

        if (isNonceRequiredOnFapiProfile) {
            validateNonceRequired(authorizationContext.clientNonce(), registeredClient,
                    authorizationContext.originalRequestURL(), authorizationContext.portalUrl(), authorizationContext.contextPath());
        }

        return processAuthorizationFlow(authorizationContext, request, signedJwt, registeredClient);
    }

    private Authentication handleOIDCStandardRequest(AuthorizationContext authorizationContext,
                                                     HttpServletRequest request,
                                                     RegisteredClient registeredClient) {
        // redirect_uri is validated BEFORE any SSO-reuse decision: both the reuse code redirect and
        // the prompt=none / invalid_request error redirects target it.
        validateRedirectUri(registeredClient, authorizationContext.redirectUri(), null,
                authorizationContext.originalRequestURL(), authorizationContext.portalUrl(), authorizationContext.contextPath());

        String rawMaxAge = request.getParameter(MAX_AGE_PARAMETER);
        String rawPrompt = request.getParameter(PROMPT_PARAMETER);
        AuthenticationParameters parameters = parseAuthenticationParameters(rawPrompt, rawMaxAge,
                request.getParameter(ACR_VALUES_PARAMETER), request.getParameter(CLAIMS_PARAMETER),
                authorizationContext, registeredClient.getClientId());
        attemptSsoReuse(request, authorizationContext, registeredClient, parameters);

        return continueToLoginPage(authorizationContext, authorizationContext, request, registeredClient,
                authorizationContext.redirectUri(), parameters);
    }

    private Authentication processAuthorizationFlow(AuthorizationContext authorizationContext,
                                                    HttpServletRequest request,
                                                    SignedJWT signedJwt,
                                                    RegisteredClient registeredClient) {
        PublicKey publicKey = didService.resolvePublicKeyFromDid(registeredClient.getClientId());
        jwtService.verifyJWTWithECKey(signedJwt.serialize(), publicKey);

        String jwtRedirectUri = jwtService.extractClaimFromPayload(signedJwt.getPayload(), OAuth2ParameterNames.REDIRECT_URI);

        // RFC 9101 §6.3: the request object is authoritative — prompt and max_age come from its
        // (now signature-verified) claims, never from the query string. The reuse context also
        // targets the validated request-object redirect_uri, the same one cached for the QR path.
        Map<String, Object> claims = signedJwt.getPayload().toJSONObject();
        Map<String, Object> requestObjectClaims = claims != null ? claims : Map.of();
        AuthorizationContext reuseContext = authorizationContext.toBuilder()
                .redirectUri(jwtRedirectUri)
                .build();
        AuthenticationParameters parameters = parseAuthenticationParameters(
                requestObjectClaims.get(PROMPT_PARAMETER), requestObjectClaims.get(MAX_AGE_PARAMETER),
                requestObjectClaims.get(ACR_VALUES_PARAMETER), requestObjectClaims.get(CLAIMS_PARAMETER),
                reuseContext, registeredClient.getClientId());
        attemptSsoReuse(request, reuseContext, registeredClient, parameters);

        return continueToLoginPage(reuseContext, authorizationContext, request, registeredClient,
                jwtRedirectUri, parameters);
    }

    private Authentication continueToLoginPage(AuthorizationContext errorContext,
                                               AuthorizationContext authorizationContext,
                                               HttpServletRequest request,
                                               RegisteredClient registeredClient,
                                               String redirectUri,
                                               AuthenticationParameters parameters) {
        Set<String> requestedScopes = scopesOf(authorizationContext.scope());
        boolean attestationRequested = dcqlProfileResolver.requestsAttestation(requestedScopes);
        List<LoginMethod> loginMethods = resolveLoginMethods(registeredClient,
                TenantDomainFilter.getCurrentTenant(request), parameters.requestedLevel(), requestedScopes);
        if (loginMethods.isEmpty()) {
            throw noLoginMethod(registeredClient, attestationRequested, errorContext);
        }

        WalletLoginWorkflow.WalletLogin walletLogin = loginMethods.equals(WALLET_ONLY)
                ? walletLoginWorkflow.start(registeredClient, authorizationContext.scope(), authorizationContext.state(),
                        authorizationContext.accessProfile())
                : null;

        // EUD-252: bound only AFTER the reuse branch — an SSO-reuse redirect to the RP must not
        // carry the login-page browser-binding cookie.
        cacheAuthorizationRequest(authorizationContext, registeredClient, redirectUri, bindLogin(request),
                walletLogin, loginMethods, parameters.requestedLevel());

        return throwRedirectAuthentication(authorizationContext.state(),
                walletLogin != null ? walletLogin.authRequest() : null, registeredClient,
                authorizationContext.portalUrl(), authorizationContext.contextPath());
    }

    private Authentication throwRedirectAuthentication(String state, String openid4vpUrl,
                                                       RegisteredClient registeredClient, String portalUrl,
                                                       String contextPath) {
        Map<String, Object> clientSettings = registeredClient.getClientSettings().getSettings();
        String loginPageUri = clientSettings.containsKey(CLIENT_SETTING_LOGIN_PAGE_URI)
                ? (String) clientSettings.get(CLIENT_SETTING_LOGIN_PAGE_URI)
                : null;

        String loginPage = loginPageUri != null
                ? loginPageUri
                : portalUrl + nullSafeContextPath(contextPath) + "/login";
        String authRequest = openid4vpUrl != null
                ? "authRequest=" + URLEncoder.encode(openid4vpUrl, StandardCharsets.UTF_8) + "&"
                : "";

        throw AuthorizationRedirectException.toLoginPage(
                loginPage + "?" + authRequest + "state=" + URLEncoder.encode(state, StandardCharsets.UTF_8));
    }

    // --- Validation methods (framework-level, kept in filter) ---

    private void throwInvalidClientAuthenticationException(String errorMessage, String clientName,
                                                           String errorCode, String originalRequestURL,
                                                           String portalUrl, String contextPath) {
        String redirectUrl = String.format(
                "%s%s/error?errorCode=%s&errorMessage=%s&clientUrl=%s&originalRequestURL=%s",
                portalUrl,
                nullSafeContextPath(contextPath),
                URLEncoder.encode(errorCode, StandardCharsets.UTF_8),
                URLEncoder.encode(errorMessage, StandardCharsets.UTF_8),
                URLEncoder.encode(clientName, StandardCharsets.UTF_8),
                URLEncoder.encode(originalRequestURL, StandardCharsets.UTF_8)
        );
        throw AuthorizationRedirectException.toErrorPage(errorMessage, redirectUrl);
    }

    /**
     * Returns the servlet context-path, defaulting to an empty string when absent (root deployment).
     * Ensures URLs are well-formed regardless of whether a context-path is configured.
     */
    private String nullSafeContextPath(String contextPath) {
        return contextPath == null ? "" : contextPath;
    }

    private String retrieveJwtFromRequestUriOrRequest(String requestUri, HttpServletRequest request,
                                                      RegisteredClient registeredClient, String originalRequestURL,
                                                      String portalUrl, String contextPath) {
        if (requestUri != null) {
            try {
                // SEC-14: SSRF protection — validate URL before outbound request
                safeUrlValidator.validate(requestUri);
                log.info("Retrieving JWT from request_uri: {}", sanitize(requestUri));
                HttpRequest httpRequest = HttpRequest.newBuilder()
                        .uri(URI.create(requestUri)).timeout(REQUEST_TIMEOUT).GET().build();
                HttpResponse<String> httpResponse = httpClient.send(httpRequest, HttpResponse.BodyHandlers.ofString());

                if (httpResponse.statusCode() != 200 || StringUtils.isBlank(httpResponse.body())) {
                    String errorCode = UUID.randomUUID().toString();
                    throwInvalidClientAuthenticationException("Failed to retrieve JWT from request_uri: Invalid response.",
                            registeredClient.getClientName(), errorCode, originalRequestURL, portalUrl, contextPath);
                }
                return httpResponse.body();
            } catch (IOException | InterruptedException e) {
                Thread.currentThread().interrupt();
                String errorCode = UUID.randomUUID().toString();
                throwInvalidClientAuthenticationException("Failed to retrieve JWT from request_uri.",
                        registeredClient.getClientName(), errorCode, originalRequestURL, portalUrl, contextPath);
            }
        }
        return request.getParameter("request");
    }

    private void validateOAuth2Parameters(RegisteredClient registeredClient, String scope,
                                          SignedJWT signedJwt, String originalRequestURL, String portalUrl,
                                          String contextPath) {
        Payload payload = signedJwt.getPayload();
        String jwtClientId = jwtService.extractClaimFromPayload(payload, CLIENT_ID);
        String jwtScope = jwtService.extractClaimFromPayload(payload, SCOPE);

        if (!registeredClient.getClientId().equals(jwtClientId) || !scope.equals(jwtScope)) {
            throwInvalidClientAuthenticationException("The OAuth 2.0 parameters do not match the JWT claims.",
                    registeredClient.getClientName(), UUID.randomUUID().toString(), originalRequestURL, portalUrl, contextPath);
        }
    }

    private void validateRedirectUri(RegisteredClient registeredClient, String redirectUri,
                                     SignedJWT signedJwt, String originalRequestURL, String portalUrl,
                                     String contextPath) {
        String jwtRedirectUri = signedJwt != null
                ? jwtService.extractClaimFromPayload(signedJwt.getPayload(), OAuth2ParameterNames.REDIRECT_URI)
                : redirectUri;

        String normalizedJwtRedirectUri = OriginNormalizer.normalizeUri(jwtRedirectUri);
        boolean isRedirectUriRegistered = normalizedJwtRedirectUri != null && registeredClient.getRedirectUris().stream()
                .anyMatch(registered -> normalizedJwtRedirectUri.equals(OriginNormalizer.normalizeUri(registered)));

        if (!isRedirectUriRegistered) {
            throwInvalidClientAuthenticationException("The redirect_uri does not match any of the registered client's redirect_uris.",
                    registeredClient.getClientName(), UUID.randomUUID().toString(), originalRequestURL, portalUrl, contextPath);
        }
        // Every authorization response (code, or an OIDC error) is built on this redirect_uri. One it
        // cannot be built on fails here, on the Verifier error page, before SSO reuse, caching or the
        // QR flow — not after the wallet POST has consumed the pending login (500, lost login).
        if (!AuthorizationResponseUri.isUsable(jwtRedirectUri)) {
            log.warn("event=authorize_redirect_uri_malformed clientId={}", registeredClient.getClientId());
            throwInvalidClientAuthenticationException("The redirect_uri cannot carry an authorization response.",
                    registeredClient.getClientName(), UUID.randomUUID().toString(), originalRequestURL, portalUrl, contextPath);
        }
    }

    private void validateNonceRequired(String clientNonce, RegisteredClient registeredClient,
                                       String originalRequestURL, String portalUrl, String contextPath) {
        if (StringUtils.isBlank(clientNonce)) {
            throwInvalidClientAuthenticationException("The 'nonce' parameter is required but is missing.",
                    registeredClient.getClientName(), UUID.randomUUID().toString(), originalRequestURL, portalUrl, contextPath);
        }
    }

    /**
     * Caches the in-flight login under its {@code state}, together with everything the wallet POST
     * will check: PKCE, client nonce, the OID4VP nonce, the /authorize tenant and the browser binding.
     *
     * <p>EUD-252 (F1): the RP-chosen {@code state} is public, so the write is put-if-absent: a second
     * /authorize with a state already in flight must not replace the victim's binding, PKCE or nonce
     * (session takeover, or at least DoS). The only accepted replacement is the same browser retrying
     * the same client/redirect_uri (equal non-null binding hashes), done with an atomic compare-and-
     * replace. Request and OID4VP nonce live in this one entry, so they always come from the same call.
     */
    private AuthorizationRedirectException noLoginMethod(RegisteredClient registeredClient,
                                                         boolean attestationRequested,
                                                         AuthorizationContext errorContext) {
        if (!attestationRequested && clientLoginMethods(registeredClient).contains(LoginMethod.WALLET)) {
            log.info("event=authorize_no_attestation_requested clientId={}", registeredClient.getClientId());
            return oidcErrorRedirect(OAuth2ErrorCodes.INVALID_SCOPE, NO_ATTESTATION_REQUESTED_DESCRIPTION,
                    errorContext);
        }
        log.info("event=authorize_unmet_authentication_requirements clientId={}", registeredClient.getClientId());
        return oidcErrorRedirect(UNMET_AUTHENTICATION_REQUIREMENTS, UNMET_AUTHENTICATION_REQUIREMENTS_DESCRIPTION,
                errorContext);
    }

    private List<LoginMethod> resolveLoginMethods(RegisteredClient registeredClient, String tenant,
                                                  RequestedAssuranceLevel requestedLevel,
                                                  Set<String> requestedScopes) {
        boolean attestationRequested = dcqlProfileResolver.requestsAttestation(requestedScopes);
        List<LoginMethod> clientMethods = clientLoginMethods(registeredClient).stream()
                .filter(method -> attestationRequested || method != LoginMethod.WALLET)
                .toList();
        AssuranceLevel walletLevel = dcqlProfileResolver.highestAssuranceLevel(requestedScopes).orElse(null);
        List<LoginMethod> loginMethods = loginMethodsResolver.resolve(clientMethods,
                tenantLoginMethodsPort.activeLoginMethods(tenant), walletLevel, requestedLevel);
        log.info("event=authorize_login_methods clientId={} methods={} requestedLevel={} essential={}",
                registeredClient.getClientId(), loginMethods,
                requestedLevel != null ? requestedLevel.level() : null,
                requestedLevel != null && requestedLevel.essential());
        return loginMethods;
    }

    @SuppressWarnings("unchecked")
    private static List<LoginMethod> clientLoginMethods(RegisteredClient registeredClient) {
        return Objects.requireNonNullElse(
                (List<LoginMethod>) registeredClient.getClientSettings().getSetting(CLIENT_SETTING_LOGIN_METHODS),
                List.of(LoginMethod.WALLET));
    }

    private static Set<String> scopesOf(String scope) {
        return scope == null || scope.isBlank() ? Set.of() : Set.copyOf(Arrays.asList(scope.trim().split("\\s+")));
    }

    private void cacheAuthorizationRequest(AuthorizationContext authorizationContext, RegisteredClient registeredClient,
                                           String redirectUri, LoginBinding loginBinding,
                                           WalletLoginWorkflow.WalletLogin walletLogin,
                                           List<LoginMethod> loginMethods, RequestedAssuranceLevel requestedLevel) {
        OAuth2AuthorizationRequest.Builder builder = OAuth2AuthorizationRequest
                .authorizationCode()
                .state(authorizationContext.state())
                .clientId(registeredClient.getClientId())
                .redirectUri(redirectUri)
                .scope(authorizationContext.scope())
                // The /authorize issuer (RFC 9207 iss of the code/abort responses), which is also the
                // scheme://host/context-path base of the login completion URL.
                .authorizationUri(authorizationContext.issuer());

        Map<String, Object> additionalParameters = new HashMap<>();
        Instant now = Instant.now();
        if (walletLogin != null) {
            walletLogin.addTo(additionalParameters);
        } else {
            additionalParameters.put(EXPIRATION, now.plusSeconds(loginSelectionTimeoutSeconds).getEpochSecond());
        }
        // An expired QR of this login can be replaced by a new one until then (LoginMethodsWorkflow.startWallet).
        additionalParameters.put(LOGIN_RENEWABLE_UNTIL, now.plusSeconds(loginSelectionTimeoutSeconds).getEpochSecond());

        putIfNotBlank(additionalParameters, NONCE, authorizationContext.clientNonce());
        putIfNotBlank(additionalParameters, PkceParameterNames.CODE_CHALLENGE, authorizationContext.codeChallenge());
        putIfNotBlank(additionalParameters, PkceParameterNames.CODE_CHALLENGE_METHOD,
                authorizationContext.codeChallengeMethod());
        if (loginBinding.browserBindingHash() != null) {
            additionalParameters.put(BROWSER_BINDING_HASH, loginBinding.browserBindingHash());
        }
        putIfNotBlank(additionalParameters, ACCESS_PROFILE, authorizationContext.accessProfile());
        if (loginBinding.tenant() != null) {
            additionalParameters.put(AUTHORIZE_TENANT, loginBinding.tenant());
        }
        additionalParameters.put(LOGIN_METHODS, loginMethods.stream().map(LoginMethod::value).toList());
        additionalParameters.put(AUDIT_CORRELATION_ID, authorizationContext.auditCorrelationId());
        if (requestedLevel != null) {
            additionalParameters.put(ACR_REQUESTED, requestedLevel.level().acrValue());
            additionalParameters.put(ACR_ESSENTIAL, requestedLevel.essential());
        }

        builder.additionalParameters(additionalParameters);
        String state = authorizationContext.state();
        if (state == null || state.isBlank()) {
            return; // nothing to key the login by: same as before (CacheStore.add ignored blank keys)
        }
        OAuth2AuthorizationRequest candidate = builder.build();
        OAuth2AuthorizationRequest existing = cacheStoreForOAuth2AuthorizationRequest.putIfAbsent(state, candidate);
        if (existing == null) {
            return;
        }
        if (isSameBrowserRetry(existing, candidate)
                && cacheStoreForOAuth2AuthorizationRequest.replace(state, existing, candidate)) {
            log.info("event=authorize_state_retry_same_browser clientId={}", registeredClient.getClientId());
            return;
        }
        log.warn("event=authorize_state_in_use clientId={} bound={}", registeredClient.getClientId(),
                loginBinding.browserBindingHash() != null);
        throwInvalidClientAuthenticationException("invalid_request: state already in use",
                registeredClient.getClientName(), UUID.randomUUID().toString(),
                authorizationContext.originalRequestURL(), authorizationContext.portalUrl(),
                authorizationContext.contextPath());
    }

    private static void putIfNotBlank(Map<String, Object> parameters, String name, String value) {
        if (value != null && !value.isBlank()) {
            parameters.put(name, value);
        }
    }

    private static boolean isSameBrowserRetry(OAuth2AuthorizationRequest existing, OAuth2AuthorizationRequest candidate) {
        Object existingBinding = existing.getAdditionalParameters().get(BROWSER_BINDING_HASH);
        Object candidateBinding = candidate.getAdditionalParameters().get(BROWSER_BINDING_HASH);
        return existingBinding != null
                && existingBinding.equals(candidateBinding)
                && Objects.equals(existing.getClientId(), candidate.getClientId())
                && Objects.equals(existing.getRedirectUri(), candidate.getRedirectUri());
    }

    /**
     * Derives the portal base URL from the incoming request, using X-Forwarded headers
     * set by nginx. In multi-tenant mode, each tenant has its own subdomain
     * (e.g., kpmg.127.0.0.1.nip.io), so the portal URL must match the request origin.
     */
    private String resolvePortalUrlFromRequest(HttpServletRequest request) {
        String host = request.getHeader("X-Forwarded-Host");
        if (host == null || host.isBlank()) {
            host = request.getServerName();
            int port = request.getServerPort();
            if (port != 80 && port != 443) {
                host = host + ":" + port;
            }
        }
        String scheme = request.getHeader("X-Forwarded-Proto");
        if (scheme == null || scheme.isBlank()) {
            scheme = request.getScheme();
        }
        return scheme + "://" + host;
    }

    private String getFullRequestUrl(HttpServletRequest request) {
        StringBuilder requestURL = new StringBuilder(request.getRequestURL());
        String queryString = request.getQueryString();
        if (queryString != null) {
            requestURL.append('?').append(queryString);
        }
        return requestURL.toString();
    }
}
