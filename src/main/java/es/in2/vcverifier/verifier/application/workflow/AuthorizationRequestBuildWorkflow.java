package es.in2.vcverifier.verifier.application.workflow;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.nimbusds.jwt.JWTClaimsSet;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.crypto.CryptoComponent;
import es.in2.vcverifier.shared.crypto.JWTService;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationRequestJWT;
import es.in2.vcverifier.verifier.domain.model.dcql.DcqlQuery;
import es.in2.vcverifier.verifier.domain.model.oid4vp.ClientMetadata;
import es.in2.vcverifier.verifier.domain.service.DcqlProfileResolver;
import es.in2.vcverifier.verifier.domain.service.IssuerAccessDcqlPolicy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.stereotype.Service;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

import static es.in2.vcverifier.shared.domain.util.Constants.AUTHORIZATION_REQUEST_ENDPOINT;
import static es.in2.vcverifier.shared.domain.util.Constants.AUTHORIZATION_RESPONSE_ENDPOINT;
import static org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames.NONCE;
import static es.in2.vcverifier.shared.domain.util.Constants.CLIENT_SETTING_CLIENT_METADATA;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.sanitize;

/**
 * Builds the OID4VP authorization request: resolves scopes to a DCQL query,
 * constructs the JWT payload, signs it, generates the openid4vp:// URL,
 * and caches the authorization request JWT.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthorizationRequestBuildWorkflow {

    /**
     * OID4VP §5.8: static Self-Issued OP v2 discovery audience.
     */
    private static final String SELF_ISSUED_V2 = "https://self-issued.me/v2";

    private static final int REQUEST_ID_BYTES = 6;

    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Characters left unencoded in the QR's query values: RFC 3986 unreserved characters plus
     * ':' and '/', which RFC 3986 §3.4 allows literally in a query. Keeping them literal shortens
     * the QR payload so that it fits QR version 7; in particular the ':' of the client_id prefix
     * ({@code did:key:}, {@code x509_hash:}) is left unencoded on purpose. Every other character is
     * percent-encoded, including the sub-delims ({@code ;} and {@code ,} are read as separators by
     * some parsers) and the query delimiters ({@code & = + # %}).
     */
    private static final String QUERY_SAFE =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~:/";

    private final JWTService jwtService;
    private final CryptoComponent cryptoComponent;
    private final BackendConfig backendConfig;
    private final CacheStore<AuthorizationRequestJWT> cacheStoreForAuthorizationRequestJWT;
    private final DcqlProfileResolver dcqlProfileResolver;
    private final ObjectMapper objectMapper;

    /**
     * @param requestId id of the cached request object for the QR ({@code /oid4vp/r/{requestId}})
     * @param vpNonce OID4VP nonce embedded in the request object. EUD-252 (F1): NOT cached here — the
     *                caller stores it in the same atomic authorization-request entry as the rest of the
     *                login, so a concurrent /authorize reusing the state can never swap it.
     */
    public record Result(String signedAuthRequestJwt, String openid4vpUrl, String requestId, String vpNonce) {

        /** Convenience for callers that don't need the VP nonce. */
        public Result(String signedAuthRequestJwt, String openid4vpUrl, String requestId) {
            this(signedAuthRequestJwt, openid4vpUrl, requestId, null);
        }
    }

    /**
     * Resolves the scope to a DCQL query, builds the JWT payload for an OID4VP
     * authorization request, signs it, generates the openid4vp:// redirect URL,
     * and caches the JWT.
     *
     * @param registeredClient   the requesting client, used to resolve client_metadata
     * @param scope        the requested scope (e.g. "openid learcredential.employee")
     * @param state        the OAuth2 state parameter
     * @param accessProfile optional named restriction applied on top of the scope's DCQL query
     *                      (e.g. {@code issuer_access}); null or blank leaves the query untouched
     * @return a Result with the signed JWT, openid4vp URL and nonce
     */
    public Result buildAuthorizationRequest(RegisteredClient registeredClient, String scope, String state, String accessProfile) {
        return buildAuthorizationRequest(registeredClient, scope, state, UUID.randomUUID().toString(), accessProfile);
    }

    /**
     * Builds the same-device variant of the request of a login that already has its cross-device (QR)
     * request: same scope, DCQL query and {@code nonce}, but its own {@code state}, so the Response URI
     * can tell which of the two requests the wallet answered (OID4VP 1.0 §13.3: the Verifier sends a
     * request-id as {@code state}). The alias {@code state} is mapped back to the login by the caller.
     *
     * @param nonce the OID4VP nonce of the login (the same one the QR request carries)
     */
    public Result buildSameDeviceAuthorizationRequest(RegisteredClient registeredClient, String scope,
                                                      String aliasState, String nonce, String accessProfile) {
        return buildAuthorizationRequest(registeredClient, scope, aliasState, nonce, accessProfile);
    }

    private Result buildAuthorizationRequest(RegisteredClient registeredClient, String scope, String state,
                                             String nonce, String accessProfile) {
        DcqlQuery dcqlQuery = applyAccessProfile(dcqlProfileResolver.resolve(scope), accessProfile);

        String jwtPayload = buildJwtPayload(scope, state, nonce, dcqlQuery, registeredClient);
        String signedJwt = jwtService.issueJWTwithOI4VPType(jwtPayload);

        // Cache the auth request JWT keyed by a new id for the QR
        String requestId = generateRequestId();
        cacheStoreForAuthorizationRequestJWT.add(
                requestId,
                AuthorizationRequestJWT.builder().authRequest(signedJwt).build()
        );

        String openid4vpUrl = generateOpenId4VpUrl(requestId);

        return new Result(signedJwt, openid4vpUrl, requestId, nonce);
    }

    /**
     * Validates that the scope maps to configured DCQL profiles, without building any request.
     * Same check {@link #buildAuthorizationRequest} runs first; used by the SSO-reuse path, which
     * issues a code without building an OID4VP request and must not accept a scope the QR path
     * would reject.
     *
     * @throws es.in2.vcverifier.verifier.domain.exception.InvalidScopeException if the scope is not supported
     */
    public void validateScope(String scope) {
        dcqlProfileResolver.resolve(scope);
    }

    private DcqlQuery applyAccessProfile(DcqlQuery dcqlQuery, String accessProfile) {
        if (accessProfile == null || accessProfile.isBlank()) {
            return dcqlQuery;
        }
        if (IssuerAccessDcqlPolicy.ACCESS_PROFILE.equals(accessProfile.trim())) {
            return IssuerAccessDcqlPolicy.restrict(dcqlQuery);
        }
        log.warn("event=access_profile_unknown value={}", sanitize(accessProfile));
        return dcqlQuery;
    }

    private String buildJwtPayload(String scope, String state, String nonce, DcqlQuery dcqlQuery, RegisteredClient registeredClient) {
        Instant issueTime = Instant.now();
        // Lives as long as the login and as the cached request object (CacheStoreConfig): a request is always
        // built after its login started, so it never expires while the login is still open.
        Instant expirationTime = issueTime.plusSeconds(backendConfig.getLoginTimeoutSeconds());

        String clientId = cryptoComponent.getClientId();
        log.info("RegisteredClient: " + registeredClient);

        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(clientId)
                .audience(SELF_ISSUED_V2)
                .issueTime(Date.from(issueTime))
                .expirationTime(Date.from(expirationTime))
                .claim(OAuth2ParameterNames.CLIENT_ID, clientId)
                .claim(NONCE, nonce)
                .claim("response_uri", backendConfig.getUrl() + AUTHORIZATION_RESPONSE_ENDPOINT)
                .claim(OAuth2ParameterNames.SCOPE, scope)
                .claim(OAuth2ParameterNames.STATE, state)
                .claim(OAuth2ParameterNames.RESPONSE_TYPE, "vp_token")
                .claim("response_mode", "direct_post")
                .claim("dcql_query", objectMapper.convertValue(dcqlQuery, Map.class))
                .jwtID(UUID.randomUUID().toString());

        // OID4VP §5.1: include client_metadata when using x509_hash or did: prefix
        if (clientId.startsWith("x509_hash:") || clientId.startsWith("did:")) {
            ClientMetadata clientMetadata = resolveClientMetadata(registeredClient);
            builder.claim("client_metadata", objectMapper.convertValue(clientMetadata, Map.class));
        }

        return builder.build().toString();
    }

    private ClientMetadata resolveClientMetadata(RegisteredClient registeredClient) {
        Map<String, Object> settings = registeredClient.getClientSettings().getSettings();
        Object stored = settings.get(CLIENT_SETTING_CLIENT_METADATA);

        if (stored instanceof ClientMetadata cm) {
            return cm;
        }
        return ClientMetadata.defaultMetadata();
    }

    private String generateRequestId() {
        byte[] bytes = new byte[REQUEST_ID_BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private String generateOpenId4VpUrl(String requestId) {
        String requestUri = backendConfig.getUrl() + AUTHORIZATION_REQUEST_ENDPOINT + requestId;
        return "openid4vp://?client_id=" + encodeQueryValue(cryptoComponent.getClientId())
                + "&request_uri=" + encodeQueryValue(requestUri);
    }

    private static String encodeQueryValue(String value) {
        StringBuilder encoded = new StringBuilder(value.length());
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            char c = (char) (b & 0xFF);
            if (QUERY_SAFE.indexOf(c) >= 0) {
                encoded.append(c);
            } else {
                encoded.append('%').append(String.format("%02X", b & 0xFF));
            }
        }
        return encoded.toString();
    }
}
