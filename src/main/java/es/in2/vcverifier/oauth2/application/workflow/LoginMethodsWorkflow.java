package es.in2.vcverifier.oauth2.application.workflow;

import es.in2.vcverifier.oauth2.domain.model.SameDeviceLogin;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.shared.domain.model.LoginMethod;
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

import static es.in2.vcverifier.shared.domain.util.Constants.ACCESS_PROFILE;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_ESSENTIAL;
import static es.in2.vcverifier.shared.domain.util.Constants.ACR_REQUESTED;
import static es.in2.vcverifier.shared.domain.util.Constants.AUTHORIZE_TENANT;
import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_METHODS;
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

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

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

    public WalletRequestResult startWallet(String state, String tenant) {
        Optional<OAuth2AuthorizationRequest> open = openLogin(state, tenant);
        if (open.isEmpty()) {
            return new WalletRequestResult.LoginNotFound();
        }
        if (!loginMethodsOf(open.get()).contains(LoginMethod.WALLET.value())) {
            log.warn("event=login_wallet_not_offered clientId={}", sanitize(open.get().getClientId()));
            return new WalletRequestResult.MethodNotOffered();
        }
        RegisteredClient registeredClient = registeredClientRepository.findByClientId(open.get().getClientId());
        if (registeredClient == null) {
            log.warn("event=login_wallet_client_not_found clientId={}", sanitize(open.get().getClientId()));
            return new WalletRequestResult.LoginNotFound();
        }

        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.compute(state,
                (key, current) -> current == null || current.getAdditionalParameters().containsKey(WALLET_AUTH_REQUEST)
                        ? current
                        : withWalletRequest(current, registeredClient, state));
        if (login == null || !(login.getAdditionalParameters().get(WALLET_AUTH_REQUEST) instanceof String authRequest)) {
            return new WalletRequestResult.LoginNotFound();
        }
        return new WalletRequestResult.Created(authRequest, secondsLeft(login));
    }

    /**
     * Creates the same-device wallet request of an open login (OID4VP 1.0 §8.2, HAIP 1.0 §5.1). Only the
     * browser that started the login may ask for it, proved by its {@code __Host-sso-tx} binding cookie:
     * the wallet's answer sends the user back to THIS browser, so the login must belong to it.
     * The QR request of the login is not touched. Each call returns a new request; all of them belong to
     * the same login, so the first one answered wins and the others stop working.
     *
     * @param browserBindingHash SHA-256 (hex) of the request's binding cookie, or {@code null} when it has none
     */
    public WalletRequestResult startSameDeviceWallet(String state, String tenant, String browserBindingHash) {
        // The binding is checked before anything is written: a request from another browser changes nothing.
        Optional<OAuth2AuthorizationRequest> open = openLogin(state, tenant);
        if (open.isEmpty()) {
            return new WalletRequestResult.LoginNotFound();
        }
        if (!isBoundTo(open.get(), browserBindingHash)) {
            log.warn("event=login_same_device_binding_rejected clientId={}", sanitize(open.get().getClientId()));
            return new WalletRequestResult.BindingRejected();
        }

        // Creates the QR request if the login has none yet: it holds the OID4VP nonce both requests share.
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
        String authRequest = walletLoginWorkflow.startSameDevice(registeredClient, String.join(" ", login.getScopes()),
                aliasState, nonce, (String) login.getAdditionalParameters().get(ACCESS_PROFILE));
        log.info("event=login_same_device_request_created clientId={}", sanitize(login.getClientId()));
        return new WalletRequestResult.Created(authRequest, created.expiresIn());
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

    private Optional<OAuth2AuthorizationRequest> openLogin(String state, String tenant) {
        OAuth2AuthorizationRequest login = cacheStoreForOAuth2AuthorizationRequest.getIfPresent(state);
        if (login == null) {
            log.debug("event=login_not_found state={}", sanitize(state));
            return Optional.empty();
        }
        Map<String, Object> parameters = login.getAdditionalParameters();
        if (!Objects.equals(parameters.get(AUTHORIZE_TENANT), tenant)) {
            log.warn("event=login_tenant_mismatch clientId={}", sanitize(login.getClientId()));
            return Optional.empty();
        }
        if (secondsLeft(login) <= 0) {
            log.debug("event=login_expired clientId={}", sanitize(login.getClientId()));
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
