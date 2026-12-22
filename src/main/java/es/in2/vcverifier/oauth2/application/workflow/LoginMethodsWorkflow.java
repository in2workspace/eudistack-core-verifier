package es.in2.vcverifier.oauth2.application.workflow;

import es.in2.vcverifier.oauth2.domain.model.AuthorizationRequestJWT;
import es.in2.vcverifier.oauth2.domain.model.SameDeviceLogin;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.domain.model.LoginMethod;
import es.in2.vcverifier.shared.domain.util.LoginLifetime;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static es.in2.vcverifier.shared.domain.util.Constants.ACCESS_PROFILE;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_ESSENTIAL;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_REQUESTED;
import static es.in2.vcverifier.shared.domain.util.Constants.AUTHORIZE_TENANT;
import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_METHODS;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;
import static es.in2.vcverifier.shared.domain.util.Constants.SAME_DEVICE_ALIAS;
import static es.in2.vcverifier.shared.domain.util.Constants.SAME_DEVICE_REQUEST_ID;
import static es.in2.vcverifier.shared.domain.util.Constants.VP_NONCE;
import static es.in2.vcverifier.shared.domain.util.Constants.WALLET_AUTH_REQUEST;
import static es.in2.vcverifier.shared.domain.util.LogSanitizer.sanitize;

@Slf4j
@Service
@RequiredArgsConstructor
public class LoginMethodsWorkflow {

    private final CacheStore<OAuth2AuthorizationRequest> cacheStoreForOAuth2AuthorizationRequest;
    private final RegisteredClientRepository registeredClientRepository;
    private final WalletLoginWorkflow walletLoginWorkflow;
    private final CacheStore<SameDeviceLogin> cacheStoreForSameDeviceLogin;
    private final CacheStore<AuthorizationRequestJWT> cacheStoreForAuthorizationRequestJWT;

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    /** A renewed wallet request shorter than this is not worth showing: the login is treated as gone. */
    static final long MIN_RENEWED_REQUEST_SECONDS = 30;

    public record LoginMethods(List<String> methods, String essentialLevel) {
    }

    public sealed interface WalletRequestResult {

        record Created(String authRequest, long expiresIn) implements WalletRequestResult {
        }

        record LoginNotFound() implements WalletRequestResult {
        }

        /** Same-device only: the request does not carry the browser-binding cookie of the login. */
        record BindingRejected() implements WalletRequestResult {
        }

        record MethodNotOffered() implements WalletRequestResult {
        }
    }

    public Optional<LoginMethods> loginMethods(String state, String tenant) {
        return openLogin(state, tenant).map(login -> new LoginMethods(
                loginMethodsOf(login),
                Boolean.TRUE.equals(login.getAdditionalParameters().get(ACR_ESSENTIAL))
                        ? (String) login.getAdditionalParameters().get(ACR_REQUESTED)
                        : null));
    }

    /**
     * The wallet request (QR) of a login. While it is valid every call returns the same one. Once it has
     * expired, a call replaces it with a new request of the same login (PRD EUD-296 AC-17): new nonce, the
     * full login timeout again, never past {@code LOGIN_RENEWABLE_UNTIL} (/authorize plus the method
     * selection timeout). The same-device request of the replaced one carries its nonce, so it is dropped.
     */
    public WalletRequestResult startWallet(String state, String tenant) {
        Optional<OAuth2AuthorizationRequest> found = loginOfTenant(state, tenant);
        if (found.isEmpty() || (secondsLeft(found.get()) <= 0 && !isRenewable(found.get()))) {
            found.ifPresent(login -> log.debug("event=login_expired clientId={}", sanitize(login.getClientId())));
            return new WalletRequestResult.LoginNotFound();
        }
        if (!loginMethodsOf(found.get()).contains(LoginMethod.WALLET.value())) {
            log.warn("event=login_wallet_not_offered clientId={}", sanitize(found.get().getClientId()));
            return new WalletRequestResult.MethodNotOffered();
        }
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(found.get().getClientId());
        if (registeredClient == null) {
            log.warn("event=login_wallet_client_not_found clientId={}", sanitize(found.get().getClientId()));
            return new WalletRequestResult.LoginNotFound();
        }

        AtomicReference<OAuth2AuthorizationRequest> replaced = new AtomicReference<>();
        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.compute(state,
                (key, current) -> currentWalletRequest(current, registeredClient, state, replaced));
        if (replaced.get() != null) {
            dropSameDeviceRequest(replaced.get());
        }
        if (login == null || secondsLeft(login) <= 0
                || !(login.getAdditionalParameters().get(WALLET_AUTH_REQUEST) instanceof String authRequest)) {
            return new WalletRequestResult.LoginNotFound();
        }
        return new WalletRequestResult.Created(authRequest, secondsLeft(login));
    }

    /**
     * The login as it must be stored for {@link #startWallet}: an open login keeps its wallet request or gets
     * its first one; an expired but renewable login gets a new one, and the login it replaces goes into
     * {@code replaced}; anything else is left as it is.
     */
    private OAuth2AuthorizationRequest currentWalletRequest(OAuth2AuthorizationRequest current,
                                                            RegisteredClient registeredClient, String state,
                                                            AtomicReference<OAuth2AuthorizationRequest> replaced) {
        if (current == null) {
            return null;
        }
        if (secondsLeft(current) > 0) {
            return current.getAdditionalParameters().containsKey(WALLET_AUTH_REQUEST)
                    ? current
                    : withWalletRequest(current, registeredClient, state);
        }
        if (!isRenewable(current)) {
            return current;
        }
        replaced.set(current);
        return withRenewedWalletRequest(current, registeredClient, state);
    }

    /**
     * Creates the same-device wallet request of an open login (OID4VP 1.0 §8.2, HAIP 1.0 §5.1). Only the
     * browser that started the login may ask for it, proved by its {@code __Host-sso-tx} binding cookie:
     * the wallet's answer sends the user back to THIS browser, so the login must belong to it.
     * The QR request of the login is not touched. A login has at most one live same-device request: each call
     * creates a new one and drops the one it replaces (its alias and its request object), so calling it again
     * and again cannot fill the caches shared by every tenant.
     *
     * @param browserBindingHash SHA-256 (hex) of the request's binding cookie, or {@code null} when it has none
     */
    public WalletRequestResult startSameDeviceWallet(String state, String tenant, String browserBindingHash) {
        // The binding is checked before anything is written: a request from another browser changes nothing.
        Optional<OAuth2AuthorizationRequest> found = loginOfTenant(state, tenant);
        if (found.isEmpty() || (secondsLeft(found.get()) <= 0 && !isRenewable(found.get()))) {
            return new WalletRequestResult.LoginNotFound();
        }
        if (!isBoundTo(found.get(), browserBindingHash)) {
            log.warn("event=login_same_device_binding_rejected clientId={}", sanitize(found.get().getClientId()));
            return new WalletRequestResult.BindingRejected();
        }

        // Creates (or renews) the QR request: it holds the OID4VP nonce both requests share.
        WalletRequestResult qrRequest = startWallet(state, tenant);
        if (!(qrRequest instanceof WalletRequestResult.Created created)) {
            return qrRequest;
        }
        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.getIfPresent(state);
        RegisteredClient registeredClient = login == null ? null
                : registeredClientRepository.findByClientId(login.getClientId());
        if (registeredClient == null || !(login.getAdditionalParameters().get(VP_NONCE) instanceof String nonce)) {
            return new WalletRequestResult.LoginNotFound();
        }

        String aliasState = newAliasState();
        cacheStoreForSameDeviceLogin.add(aliasState, new SameDeviceLogin(state));
        WalletLoginWorkflow.SameDeviceRequest request = walletLoginWorkflow.startSameDevice(registeredClient,
                String.join(" ", login.getScopes()), aliasState, nonce,
                (String) login.getAdditionalParameters().get(ACCESS_PROFILE));

        AtomicReference<OAuth2AuthorizationRequest> previous = new AtomicReference<>();
        cacheStoreForOAuth2AuthorizationRequest.compute(state, (key, current) -> {
            // Gone (answered, aborted) or renewed with another nonce meanwhile: the new request is already stale.
            if (current == null || !nonce.equals(current.getAdditionalParameters().get(VP_NONCE))) {
                return current;
            }
            previous.set(current);
            return OAuth2AuthorizationRequest.from(current)
                    .additionalParameters(parameters -> {
                        parameters.put(SAME_DEVICE_ALIAS, aliasState);
                        parameters.put(SAME_DEVICE_REQUEST_ID, request.requestId());
                    })
                    .build();
        });
        if (previous.get() == null) {
            dropSameDeviceRequest(aliasState, request.requestId());
            return new WalletRequestResult.LoginNotFound();
        }
        dropSameDeviceRequest(previous.get());
        log.info("event=login_same_device_request_created clientId={}", sanitize(login.getClientId()));
        return new WalletRequestResult.Created(request.authRequest(), created.expiresIn());
    }

    /** Drops the same-device request {@code login} holds, if any: its alias and its request object. */
    private void dropSameDeviceRequest(OAuth2AuthorizationRequest login) {
        Map<String, Object> parameters = login.getAdditionalParameters();
        dropSameDeviceRequest(parameters.get(SAME_DEVICE_ALIAS) instanceof String alias ? alias : null,
                parameters.get(SAME_DEVICE_REQUEST_ID) instanceof String requestId ? requestId : null);
    }

    private void dropSameDeviceRequest(String aliasState, String requestId) {
        if (aliasState != null) {
            cacheStoreForSameDeviceLogin.remove(aliasState);
        }
        if (requestId != null) {
            cacheStoreForAuthorizationRequestJWT.remove(requestId);
        }
    }

    private static String newAliasState() {
        byte[] bytes = new byte[16];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static boolean isBoundTo(OAuth2AuthorizationRequest login, String browserBindingHash) {
        return browserBindingHash != null
                && login.getAdditionalParameters().get(BROWSER_BINDING_HASH) instanceof String expected
                && MessageDigest.isEqual(expected.getBytes(StandardCharsets.UTF_8),
                browserBindingHash.getBytes(StandardCharsets.UTF_8));
    }

    private OAuth2AuthorizationRequest withWalletRequest(OAuth2AuthorizationRequest login,
                                                         RegisteredClient registeredClient, String state) {
        WalletLoginWorkflow.WalletLogin walletLogin = walletLoginWorkflow.start(registeredClient,
                String.join(" ", login.getScopes()), state, (String) login.getAdditionalParameters().get(ACCESS_PROFILE));
        log.info("event=login_wallet_request_created clientId={}", sanitize(login.getClientId()));
        return OAuth2AuthorizationRequest.from(login)
                .additionalParameters(walletLogin::addTo)
                .build();
    }

    /**
     * A new wallet request of the same login, replacing an expired one: new nonce (a presentation to the
     * replaced request no longer matches), the login timeout again, capped at {@code LOGIN_RENEWABLE_UNTIL}.
     * The same-device request of the replaced one is forgotten here and dropped by the caller.
     */
    private OAuth2AuthorizationRequest withRenewedWalletRequest(OAuth2AuthorizationRequest login,
                                                                RegisteredClient registeredClient, String state) {
        long renewableUntil = ((Number) login.getAdditionalParameters().get(LOGIN_RENEWABLE_UNTIL)).longValue();
        WalletLoginWorkflow.WalletLogin walletLogin = walletLoginWorkflow.start(registeredClient,
                String.join(" ", login.getScopes()), state, (String) login.getAdditionalParameters().get(ACCESS_PROFILE));
        log.info("event=login_wallet_request_renewed clientId={}", sanitize(login.getClientId()));
        return OAuth2AuthorizationRequest.from(login)
                .additionalParameters(parameters -> {
                    walletLogin.addTo(parameters);
                    parameters.put(EXPIRATION, Math.min(walletLogin.expiresAt(), renewableUntil));
                    parameters.remove(SAME_DEVICE_ALIAS);
                    parameters.remove(SAME_DEVICE_REQUEST_ID);
                })
                .build();
    }

    /**
     * An expired login whose wallet request can be replaced: it had one, and enough of its renewal window is
     * left for a usable new one. A login cached without the window (before this version) is not renewable.
     */
    private static boolean isRenewable(OAuth2AuthorizationRequest login) {
        Map<String, Object> parameters = login.getAdditionalParameters();
        return parameters.containsKey(WALLET_AUTH_REQUEST)
                && parameters.get(LOGIN_RENEWABLE_UNTIL) instanceof Number renewableUntil
                && renewableUntil.longValue() - Instant.now().getEpochSecond() >= MIN_RENEWED_REQUEST_SECONDS;
    }

    /** A login still open for choosing the method, even when its wallet request has expired. */
    private Optional<OAuth2AuthorizationRequest> openLogin(String state, String tenant) {
        return loginOfTenant(state, tenant).filter(login -> {
            if (LoginLifetime.isOpenForMethodChoice(login.getAdditionalParameters(), Instant.now().getEpochSecond())) {
                return true;
            }
            log.debug("event=login_expired clientId={}", sanitize(login.getClientId()));
            return false;
        });
    }

    /** The login of {@code state}, open or expired, when it was started on {@code tenant}. */
    private Optional<OAuth2AuthorizationRequest> loginOfTenant(String state, String tenant) {
        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.getIfPresent(state);
        if (login == null) {
            log.debug("event=login_not_found state={}", sanitize(state));
            return Optional.empty();
        }
        if (!Objects.equals(login.getAdditionalParameters().get(AUTHORIZE_TENANT), tenant)) {
            log.warn("event=login_tenant_mismatch clientId={}", sanitize(login.getClientId()));
            return Optional.empty();
        }
        return Optional.of(login);
    }

    @SuppressWarnings("unchecked")
    private static List<String> loginMethodsOf(OAuth2AuthorizationRequest login) {
        Object methods = login.getAdditionalParameters().get(LOGIN_METHODS);
        return methods instanceof List<?> list ? (List<String>) list : List.of(LoginMethod.WALLET.value());
    }

    private static long secondsLeft(OAuth2AuthorizationRequest login) {
        if (!(login.getAdditionalParameters().get(EXPIRATION) instanceof Number expiration)) {
            return 0;
        }
        return Math.max(0, expiration.longValue() - Instant.now().getEpochSecond());
    }
}
