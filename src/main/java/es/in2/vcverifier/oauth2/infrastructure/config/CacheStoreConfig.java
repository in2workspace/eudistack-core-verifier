package es.in2.vcverifier.oauth2.infrastructure.config;

import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationCodeData;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationRequestJWT;
import es.in2.vcverifier.oauth2.domain.model.RefreshTokenDataCache;
import es.in2.vcverifier.oauth2.domain.model.SameDeviceLogin;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.sso.domain.model.PendingSsoLogin;
import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.security.cert.X509Certificate;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;

import static es.in2.vcverifier.shared.domain.util.Constants.JTI_CACHE_TTL_SECONDS;

@Configuration
@RequiredArgsConstructor
public class CacheStoreConfig {

    private final BackendConfig backendConfig;

    // EUD-252 (F1): the former cacheForNonceByState bean is gone — the OID4VP nonce now lives in the
    // cached OAuth2AuthorizationRequest (Constants.VP_NONCE), written atomically with the rest of the
    // login, so a concurrent /authorize reusing the public state can't swap it independently.

    @Bean
    public CacheStore<AuthorizationRequestJWT> cacheStoreForAuthorizationRequestJWT() {
        return new CacheStore<>(
                backendConfig.getLoginTimeoutSeconds(),
                TimeUnit.SECONDS);
    }

    // OID4VP same-device return: random wallet-facing state -> login state. TTL = login timeout, so an alias
    // never outlives the request object that carries it.
    @Bean
    public CacheStore<SameDeviceLogin> cacheStoreForSameDeviceLogin() {
        return new CacheStore<>(
                backendConfig.getLoginTimeoutSeconds(),
                TimeUnit.SECONDS);
    }

    @Bean
    public CacheStore<RefreshTokenDataCache> cacheStoreForRefreshTokenData() {
        return new CacheStore<>(
                backendConfig.getRefreshTokenExpirationSeconds(),
                TimeUnit.SECONDS);
    }

    @Bean
    public CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest() {
        return new CacheStore<>(backendConfig.getPendingLoginRetentionSeconds(), TimeUnit.SECONDS);
    }

    @Bean
    public CacheStore<AuthorizationCodeData> cacheStoreForAuthorizationCodeData() {
        return new CacheStore<>(10, TimeUnit.MINUTES);
    }

    // EUD-252: cross-device logins verified by the wallet but not yet closed by the browser that
    // started them. Short TTL: the browser is already listening on SSE and follows the close URL
    // within seconds; keyed by SHA-256 of the one-time handle, never by the raw handle.
    @Bean
    public CacheStore<PendingSsoLogin> cacheStoreForPendingSsoLogin() {
        return new CacheStore<>(60, TimeUnit.SECONDS);
    }

    // JTI cache TTL: 2x access token lifetime (900s) to cover clock skew and retries
    @Bean
    public CacheStore<String> jtiCacheStore() {
        return new CacheStore<>(JTI_CACHE_TTL_SECONDS, TimeUnit.SECONDS);
    }

    // EUD-149: the SSO credential snapshot used to live here (CacheStore<JsonNode>, in-memory,
    // non-distributed) — removed. It now persists encrypted as sso_session.credential_snapshot
    // (see AesGcmSsoCredentialCipherAdapter / EstablishSsoSessionWorkflow), so a reuse landing on
    // a different replica than the one that established the session can still decrypt it.

    @Bean
    public Set<String> allowedClientsOrigins() {
        return Collections.synchronizedSet(new HashSet<>());
    }

    // SEC-S3: maxSize bounded to prevent memory exhaustion; 24h TTL suits CA cert lifetimes
    @Bean
    public CacheStore<List<X509Certificate>> aiaCertCacheStore() {
        return new CacheStore<>(24, TimeUnit.HOURS, 1_000L);
    }

}
