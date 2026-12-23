package es.in2.vcverifier.oauth2.application.workflow;

import com.google.common.base.Ticker;
import com.google.common.cache.CacheBuilder;
import es.in2.vcverifier.oauth2.application.workflow.LoginMethodsWorkflow.LoginMethods;
import es.in2.vcverifier.oauth2.application.workflow.LoginMethodsWorkflow.WalletRequestResult;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationRequestJWT;
import es.in2.vcverifier.oauth2.domain.model.SameDeviceLogin;
import es.in2.vcverifier.shared.config.BackendConfig;
import es.in2.vcverifier.shared.config.CacheStore;
import es.in2.vcverifier.verifier.application.workflow.AuthorizationRequestBuildWorkflow;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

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
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class LoginMethodsWorkflowTest {

    private static final String STATE = "s-1";
    private static final String TENANT = "cgcom";
    private static final String CLIENT_ID = "issuance-portal";
    private static final String SCOPE = "openid doctorid";
    private static final String HIGH = "http://eidas.europa.eu/LoA/high";
    private static final String AUTH_REQUEST = "openid4vp://?client_id=verifier&request_uri=https://verifier/oid4vp/r/abc";

    @Mock
    private RegisteredClientRepository registeredClientRepository;

    @Mock
    private AuthorizationRequestBuildWorkflow authorizationRequestBuildWorkflow;

    @Mock
    private BackendConfig backendConfig;

    private CacheStore<OAuth2AuthorizationRequest> cache;
    private final CacheStore<SameDeviceLogin> sameDeviceCache = new CacheStore<>(10, TimeUnit.MINUTES);
    private final CacheStore<AuthorizationRequestJWT> requestObjectCache = new CacheStore<>(10, TimeUnit.MINUTES);
    private LoginMethodsWorkflow workflow;

    @BeforeEach
    void setUp() {
        cache = new CacheStore<>(10, TimeUnit.MINUTES);
        workflow = new LoginMethodsWorkflow(cache, registeredClientRepository,
                new WalletLoginWorkflow(authorizationRequestBuildWorkflow, backendConfig), sameDeviceCache,
                requestObjectCache);
        lenient().when(backendConfig.getLoginTimeoutSeconds()).thenReturn(120L);
    }

    // ---- loginMethods ----

    @Test
    void loginMethods_returnsTheMethodsInTheirOrder() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")));

        assertThat(workflow.loginMethods(STATE, TENANT))
                .contains(new LoginMethods(List.of("x509", "wallet"), null));
    }

    @Test
    void loginMethods_returnsTheEssentialLevel() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509"), ACR_REQUESTED, HIGH, ACR_ESSENTIAL, true));

        assertThat(workflow.loginMethods(STATE, TENANT)).contains(new LoginMethods(List.of("x509"), HIGH));
    }

    @Test
    void loginMethods_doesNotReturnAPreferredLevel() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), ACR_REQUESTED, HIGH, ACR_ESSENTIAL, false));

        assertThat(workflow.loginMethods(STATE, TENANT)).get().extracting(LoginMethods::essentialLevel).isNull();
    }

    @Test
    void loginMethods_ofALoginWithoutMethods_isTheWallet() {
        cacheLogin(Map.of());

        assertThat(workflow.loginMethods(STATE, TENANT)).contains(new LoginMethods(List.of("wallet"), null));
    }

    @Test
    void loginMethods_unknownState_isEmpty() {
        assertThat(workflow.loginMethods("unknown", TENANT)).isEmpty();
    }

    @Test
    void loginMethods_ofAnotherTenant_isEmpty() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")));

        assertThat(workflow.loginMethods(STATE, "sandbox")).isEmpty();
    }

    @Test
    void loginMethods_ofAnExpiredLogin_isEmpty() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")), Instant.now().minusSeconds(1));

        assertThat(workflow.loginMethods(STATE, TENANT)).isEmpty();
    }

    @Test
    void loginMethods_qrExpiredWhileTheMethodSelectionLasts_stillReturnsThem() {
        // The person may change to another method after the QR expired (PRD EUD-296 AC-17)
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST,
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(120).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.loginMethods(STATE, TENANT)).contains(new LoginMethods(List.of("x509", "wallet"), null));
    }

    @Test
    void loginMethods_qrAndMethodSelectionBothExpired_isEmpty() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST,
                        LOGIN_RENEWABLE_UNTIL, Instant.now().minusSeconds(1).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.loginMethods(STATE, TENANT)).isEmpty();
    }

    // ---- startWallet ----

    @Test
    void startWallet_createsTheWalletRequestAndStoresItInTheLogin() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), ACCESS_PROFILE, "issuer_access"));
        RegisteredClient client = registeredClient();
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(client);
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(client, SCOPE, STATE, "issuer_access"))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", AUTH_REQUEST, "abc", "vp-nonce"));

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        assertThat(result).isInstanceOfSatisfying(WalletRequestResult.Created.class, created -> {
            assertThat(created.authRequest()).isEqualTo(AUTH_REQUEST);
            assertThat(created.expiresIn()).isBetween(119L, 120L);
        });
        Map<String, Object> stored = cache.getIfPresent(STATE).getAdditionalParameters();
        assertThat(stored)
                .containsEntry(VP_NONCE, "vp-nonce")
                .containsEntry(WALLET_AUTH_REQUEST, AUTH_REQUEST)
                .containsEntry(LOGIN_METHODS, List.of("x509", "wallet"));
    }

    @Test
    void startWallet_startsTheLoginTimeWhenThePersonChoosesTheWallet() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")), Instant.now().plusSeconds(30));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", AUTH_REQUEST, "abc", "vp-nonce"));

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        assertThat(((WalletRequestResult.Created) result).expiresIn()).isBetween(119L, 120L);
        assertThat((Long) cache.getIfPresent(STATE).getAdditionalParameters().get(EXPIRATION))
                .isBetween(Instant.now().plusSeconds(119).getEpochSecond(), Instant.now().plusSeconds(120).getEpochSecond());
    }

    @Test
    void startWallet_calledAgain_keepsTheTimeAlreadySpent() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce"),
                Instant.now().plusSeconds(40));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        assertThat(((WalletRequestResult.Created) result).expiresIn()).isBetween(39L, 40L);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_calledAgain_returnsTheSameRequestWithoutSigningAnother() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", AUTH_REQUEST, "abc", "vp-nonce"));

        WalletRequestResult first = workflow.startWallet(STATE, TENANT);
        WalletRequestResult second = workflow.startWallet(STATE, TENANT);

        assertThat(((WalletRequestResult.Created) second).authRequest())
                .isEqualTo(((WalletRequestResult.Created) first).authRequest());
        verify(authorizationRequestBuildWorkflow, times(1)).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_withTheRequestAlreadySignedAtAuthorization_returnsIt() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce"));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        assertThat(result).isInstanceOfSatisfying(WalletRequestResult.Created.class,
                created -> assertThat(created.authRequest()).isEqualTo(AUTH_REQUEST));
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_loginWithoutTheWallet_isMethodNotOffered() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509")));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.MethodNotOffered.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_unknownState_isLoginNotFound() {
        assertThat(workflow.startWallet("unknown", TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
    }

    @Test
    void startWallet_ofAnotherTenant_isLoginNotFound() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")));

        assertThat(workflow.startWallet(STATE, "sandbox")).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_ofAnExpiredLogin_isLoginNotFound() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")), Instant.now().minusSeconds(1));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
    }

    @Test
    void startWallet_clientNoLongerRegistered_isLoginNotFound() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet")));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    // ---- startWallet: a new QR of the same login (PRD EUD-296 AC-17) ----

    private static final String NEW_AUTH_REQUEST = "openid4vp://?client_id=verifier&request_uri=https://verifier/oid4vp/r/new";

    @Test
    void startWallet_expiredRequest_isReplacedByANewOneOfTheSameLogin() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(300).getEpochSecond(),
                        SAME_DEVICE_ALIAS, "old-alias", SAME_DEVICE_REQUEST_ID, "old-request"),
                Instant.now().minusSeconds(1));
        sameDeviceCache.add("old-alias", new SameDeviceLogin(STATE));
        requestObjectCache.add("old-request", new AuthorizationRequestJWT("old-jwt"));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), eq(SCOPE), eq(STATE), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", NEW_AUTH_REQUEST, "new", "new-nonce"));

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        // A new request of the same login (same state), with the full login timeout again
        assertThat(result).isInstanceOfSatisfying(WalletRequestResult.Created.class, created -> {
            assertThat(created.authRequest()).isEqualTo(NEW_AUTH_REQUEST);
            assertThat(created.expiresIn()).isBetween(119L, 120L);
        });
        // A new nonce: a presentation to the replaced request no longer matches
        assertThat(cache.getIfPresent(STATE).getAdditionalParameters())
                .containsEntry(VP_NONCE, "new-nonce")
                .containsEntry(WALLET_AUTH_REQUEST, NEW_AUTH_REQUEST)
                .doesNotContainKeys(SAME_DEVICE_ALIAS, SAME_DEVICE_REQUEST_ID);
        // The same-device request of the replaced one carried the old nonce: dropped
        assertThat(sameDeviceCache.getIfPresent("old-alias")).isNull();
        assertThat(requestObjectCache.getIfPresent("old-request")).isNull();
    }

    @Test
    void startWallet_renewedRequest_neverOutlivesTheRenewalWindow() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(60).getEpochSecond()),
                Instant.now().minusSeconds(1));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", NEW_AUTH_REQUEST, "new", "new-nonce"));

        WalletRequestResult result = workflow.startWallet(STATE, TENANT);

        assertThat(((WalletRequestResult.Created) result).expiresIn()).isBetween(59L, 60L);
    }

    @Test
    void startWallet_renewedRequest_isReturnedAgainWhileItIsValid() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(300).getEpochSecond()),
                Instant.now().minusSeconds(1));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", NEW_AUTH_REQUEST, "new", "new-nonce"));

        workflow.startWallet(STATE, TENANT);
        WalletRequestResult second = workflow.startWallet(STATE, TENANT);

        assertThat(((WalletRequestResult.Created) second).authRequest()).isEqualTo(NEW_AUTH_REQUEST);
        verify(authorizationRequestBuildWorkflow, times(1)).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_expiredRequestWithTooLittleOfTheWindowLeft_isLoginNotFound() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        LOGIN_RENEWABLE_UNTIL,
                        Instant.now().plusSeconds(LoginMethodsWorkflow.MIN_RENEWED_REQUEST_SECONDS - 1).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_expiredRequestOfALoginWithoutRenewalWindow_isLoginNotFound() {
        // A login cached by the previous version: no window, no renewal
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce"),
                Instant.now().minusSeconds(1));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_expiredMethodSelection_isNotRenewed() {
        // No wallet request yet: the method selection expired, there is no QR to replace
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"),
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(300).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.startWallet(STATE, TENANT)).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startWallet_expiredRequestOfAnotherTenant_isNotRenewed() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(300).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.startWallet(STATE, "sandbox")).isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    // ---- startSameDeviceWallet ----

    private static final String SAME_DEVICE_URL = "openid4vp://?client_id=verifier&request_uri=https://verifier/oid4vp/r/sd";

    @Test
    void startSameDeviceWallet_boundBrowser_createsASecondRequestOfTheSameLoginAndLeavesTheQrOneAlone() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce",
                BROWSER_BINDING_HASH, "bind-hash"));
        RegisteredClient client = registeredClient();
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(client);
        ArgumentCaptor<String> aliasState = ArgumentCaptor.forClass(String.class);
        when(authorizationRequestBuildWorkflow.buildSameDeviceAuthorizationRequest(
                eq(client), eq(SCOPE), aliasState.capture(), eq("vp-nonce"), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", SAME_DEVICE_URL, "sd", "vp-nonce"));

        WalletRequestResult result = workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");

        assertThat(result).isInstanceOfSatisfying(WalletRequestResult.Created.class, created -> {
            assertThat(created.authRequest()).isEqualTo(SAME_DEVICE_URL);
            assertThat(created.expiresIn()).isBetween(119L, 120L);
        });
        // The wallet-facing state is a fresh random alias, not the login state, and it maps back to the login.
        assertThat(aliasState.getValue()).isNotEqualTo(STATE).hasSizeGreaterThanOrEqualTo(22);
        assertThat(sameDeviceCache.getIfPresent(aliasState.getValue())).isEqualTo(new SameDeviceLogin(STATE));
        // The QR request is the one already in the login, unchanged.
        assertThat(cache.getIfPresent(STATE).getAdditionalParameters()).containsEntry(WALLET_AUTH_REQUEST, AUTH_REQUEST);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startSameDeviceWallet_eachCallReturnsANewAlias() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce",
                BROWSER_BINDING_HASH, "bind-hash"));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        ArgumentCaptor<String> aliasState = ArgumentCaptor.forClass(String.class);
        when(authorizationRequestBuildWorkflow.buildSameDeviceAuthorizationRequest(
                any(), any(), aliasState.capture(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", SAME_DEVICE_URL, "sd", "vp-nonce"));

        workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");
        workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");

        assertThat(aliasState.getAllValues()).doesNotHaveDuplicates().hasSize(2);
    }

    @Test
    void startSameDeviceWallet_calledAgain_replacesThePreviousRequestAndInvalidatesIt() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce",
                BROWSER_BINDING_HASH, "bind-hash"));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        ArgumentCaptor<String> aliasState = ArgumentCaptor.forClass(String.class);
        when(authorizationRequestBuildWorkflow.buildSameDeviceAuthorizationRequest(
                any(), any(), aliasState.capture(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", SAME_DEVICE_URL, "sd-1", "vp-nonce"))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", SAME_DEVICE_URL, "sd-2", "vp-nonce"));
        // The request objects the controller would have stored for each call
        requestObjectCache.add("sd-1", new AuthorizationRequestJWT("jwt-1"));
        requestObjectCache.add("sd-2", new AuthorizationRequestJWT("jwt-2"));

        workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");
        workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");

        String first = aliasState.getAllValues().get(0);
        String second = aliasState.getAllValues().get(1);
        // Only the latest same-device request of the login can be answered
        assertThat(sameDeviceCache.getIfPresent(first)).isNull();
        assertThat(requestObjectCache.getIfPresent("sd-1")).isNull();
        assertThat(sameDeviceCache.getIfPresent(second)).isEqualTo(new SameDeviceLogin(STATE));
        assertThat(requestObjectCache.getIfPresent("sd-2")).isNotNull();
        assertThat(cache.getIfPresent(STATE).getAdditionalParameters())
                .containsEntry(SAME_DEVICE_ALIAS, second)
                .containsEntry(SAME_DEVICE_REQUEST_ID, "sd-2");
    }

    @Test
    void startSameDeviceWallet_afterTheQrExpired_renewsTheLoginRequestAndUsesItsNewNonce() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        BROWSER_BINDING_HASH, "bind-hash",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(300).getEpochSecond()),
                Instant.now().minusSeconds(1));
        when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(registeredClient());
        when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(any(), any(), any(), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", "openid4vp://new", "new", "new-nonce"));
        when(authorizationRequestBuildWorkflow.buildSameDeviceAuthorizationRequest(
                any(), any(), any(), eq("new-nonce"), any()))
                .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", SAME_DEVICE_URL, "sd", "new-nonce"));

        WalletRequestResult result = workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash");

        assertThat(result).isInstanceOfSatisfying(WalletRequestResult.Created.class, created -> {
            assertThat(created.authRequest()).isEqualTo(SAME_DEVICE_URL);
            assertThat(created.expiresIn()).isBetween(119L, 120L);
        });
    }

    @Test
    void startSameDeviceWallet_afterTheRenewalWindow_isLoginNotFound() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "old-nonce",
                        BROWSER_BINDING_HASH, "bind-hash",
                        LOGIN_RENEWABLE_UNTIL, Instant.now().minusSeconds(1).getEpochSecond()),
                Instant.now().minusSeconds(1));

        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash"))
                .isInstanceOf(WalletRequestResult.LoginNotFound.class);
        verify(authorizationRequestBuildWorkflow, never()).buildSameDeviceAuthorizationRequest(any(), any(), any(), any(), any());
    }

    @Test
    void startSameDeviceWallet_withoutTheBindingOfTheLogin_isRejectedAndCreatesNothing() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce",
                BROWSER_BINDING_HASH, "bind-hash"));

        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, null)).isInstanceOf(WalletRequestResult.BindingRejected.class);
        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, "another-browser"))
                .isInstanceOf(WalletRequestResult.BindingRejected.class);
        verify(authorizationRequestBuildWorkflow, never()).buildSameDeviceAuthorizationRequest(any(), any(), any(), any(), any());
    }

    @Test
    void startSameDeviceWallet_bindingRejected_doesNotCreateTheQrRequestOfTheLogin() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), BROWSER_BINDING_HASH, "bind-hash"));

        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, "another-browser"))
                .isInstanceOf(WalletRequestResult.BindingRejected.class);

        assertThat(cache.getIfPresent(STATE).getAdditionalParameters())
                .doesNotContainKeys(WALLET_AUTH_REQUEST, VP_NONCE);
        verify(authorizationRequestBuildWorkflow, never()).buildAuthorizationRequest(any(), any(), any(), any());
    }

    @Test
    void startSameDeviceWallet_loginWithoutBindingHash_isRejected() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), WALLET_AUTH_REQUEST, AUTH_REQUEST, VP_NONCE, "vp-nonce"));

        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash"))
                .isInstanceOf(WalletRequestResult.BindingRejected.class);
    }

    @Test
    void startSameDeviceWallet_unknownLoginOrAnotherTenant_isLoginNotFound() {
        assertThat(workflow.startSameDeviceWallet("unknown", TENANT, "bind-hash"))
                .isInstanceOf(WalletRequestResult.LoginNotFound.class);
        cacheLogin(Map.of(LOGIN_METHODS, List.of("wallet"), BROWSER_BINDING_HASH, "bind-hash"));
        assertThat(workflow.startSameDeviceWallet(STATE, "sandbox", "bind-hash"))
                .isInstanceOf(WalletRequestResult.LoginNotFound.class);
    }

    @Test
    void startSameDeviceWallet_loginWithoutTheWallet_isMethodNotOffered() {
        cacheLogin(Map.of(LOGIN_METHODS, List.of("x509"), BROWSER_BINDING_HASH, "bind-hash"));

        assertThat(workflow.startSameDeviceWallet(STATE, TENANT, "bind-hash"))
                .isInstanceOf(WalletRequestResult.MethodNotOffered.class);
    }

    @Nested
    @DisplayName("pending login retention")
    class PendingLoginRetention {

        private static final long RETENTION_SECONDS = 1200;

        private final AtomicLong nanos = new AtomicLong();

        @BeforeEach
        void setUpRetainedCache() {
            Ticker ticker = new Ticker() {
                @Override
                public long read() {
                    return nanos.get();
                }
            };
            cache = new CacheStore<>(CacheBuilder.newBuilder()
                    .expireAfterWrite(RETENTION_SECONDS, TimeUnit.SECONDS)
                    .ticker(ticker)
                    .build());
            workflow = new LoginMethodsWorkflow(cache, registeredClientRepository,
                    new WalletLoginWorkflow(authorizationRequestBuildWorkflow, backendConfig), sameDeviceCache,
                    requestObjectCache);
        }

        @Test
        void startWallet_rewritingTheLoginWithTheWalletRequest_startsTheFullRetentionAgain() {
            // Arrange
            cacheLogin(Map.of(LOGIN_METHODS, List.of("x509", "wallet"), ACCESS_PROFILE, "issuer_access"),
                    Instant.now().plusSeconds(600));
            RegisteredClient client = registeredClient();
            when(registeredClientRepository.findByClientId(CLIENT_ID)).thenReturn(client);
            when(authorizationRequestBuildWorkflow.buildAuthorizationRequest(client, SCOPE, STATE, "issuer_access"))
                    .thenReturn(new AuthorizationRequestBuildWorkflow.Result("jwt", AUTH_REQUEST, "abc", "vp-nonce"));
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(RETENTION_SECONDS - 1));

            // Act
            workflow.startWallet(STATE, TENANT);

            // Assert
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(RETENTION_SECONDS - 1));
            assertThat(cache.getIfPresent(STATE)).isNotNull();
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(2));
            assertThat(cache.getIfPresent(STATE)).isNull();
        }
    }

    private void cacheLogin(Map<String, Object> parameters) {
        cacheLogin(parameters, Instant.now().plusSeconds(120));
    }

    private void cacheLogin(Map<String, Object> parameters, Instant expiration) {
        Map<String, Object> additionalParameters = new HashMap<>(parameters);
        additionalParameters.put(EXPIRATION, expiration.getEpochSecond());
        additionalParameters.put(AUTHORIZE_TENANT, TENANT);
        cache.add(STATE, OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri("https://verifier.example.com/oidc/authorize")
                .clientId(CLIENT_ID)
                .redirectUri("https://portal.example.com/callback")
                .scope(SCOPE)
                .state(STATE)
                .additionalParameters(additionalParameters)
                .build());
    }

    private static RegisteredClient registeredClient() {
        return RegisteredClient.withId(CLIENT_ID)
                .clientId(CLIENT_ID)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://portal.example.com/callback")
                .build();
    }
}
