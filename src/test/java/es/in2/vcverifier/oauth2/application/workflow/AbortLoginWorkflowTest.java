package es.in2.vcverifier.oauth2.application.workflow;

import com.google.common.base.Ticker;
import com.google.common.cache.CacheBuilder;
import es.in2.vcverifier.shared.config.CacheStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static es.in2.vcverifier.shared.domain.util.Constants.BROWSER_BINDING_HASH;
import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

class AbortLoginWorkflowTest {

    /** Issuer of the /authorize request, cached as the request's authorizationUri. */
    private static final String ISSUER = "https://verifier.example.com/verifier";
    private static final String ISS_PARAM = "&iss=https%3A%2F%2Fverifier.example.com%2Fverifier";

    private CacheStore<OAuth2AuthorizationRequest> cache;
    private AbortLoginWorkflow workflow;

    @BeforeEach
    void setUp() {
        cache = new CacheStore<>(10, TimeUnit.MINUTES);
        workflow = new AbortLoginWorkflow(cache);
    }

    private void cacheExpiredLogin(String state, String redirectUri) {
        cacheLogin(state, redirectUri, Map.of(EXPIRATION, Instant.now().minusSeconds(1).getEpochSecond()));
    }

    private void cacheLogin(String state, String redirectUri, Map<String, Object> additionalParameters) {
        cache.add(state, OAuth2AuthorizationRequest.authorizationCode()
                .authorizationUri(ISSUER)
                .clientId("marketplace-client")
                .redirectUri(redirectUri)
                .state(state)
                .additionalParameters(additionalParameters)
                .build());
    }

    @Test
    void abort_loginNotExpiredYet_isRejectedAndLeftPending() {
        cacheLogin("state-1", "https://rp.example.com/cb",
                Map.of(EXPIRATION, Instant.now().plusSeconds(60).getEpochSecond()));

        assertThat(workflow.abort("state-1")).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull();
    }

    @Test
    void abort_loginInProgressFromTheBrowserThatStartedIt_isCancelled() {
        cacheLogin("state-1", "https://rp.example.com/cb", Map.of(
                EXPIRATION, Instant.now().plusSeconds(300).getEpochSecond(),
                BROWSER_BINDING_HASH, "binding-hash"));

        assertThat(workflow.abort("state-1", "binding-hash"))
                .contains("https://rp.example.com/cb?error=access_denied&error_description=login_cancelled&state=state-1"
                        + ISS_PARAM);
        assertThat(cache.getIfPresent("state-1")).isNull();
    }

    @Test
    void abort_loginInProgressFromAnotherBrowser_isRejectedAndLeftPending() {
        cacheLogin("state-1", "https://rp.example.com/cb", Map.of(
                EXPIRATION, Instant.now().plusSeconds(300).getEpochSecond(),
                BROWSER_BINDING_HASH, "binding-hash"));

        assertThat(workflow.abort("state-1", "another-hash")).isEmpty();
        assertThat(workflow.abort("state-1", null)).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull();
    }

    @Test
    void abort_loginInProgressWithoutBrowserBinding_isRejected() {
        cacheLogin("state-1", "https://rp.example.com/cb",
                Map.of(EXPIRATION, Instant.now().plusSeconds(300).getEpochSecond()));

        assertThat(workflow.abort("state-1", "binding-hash")).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull();
    }

    @Test
    void abort_withinTheMarginBeforeExpiration_isAccepted() {
        cacheLogin("state-1", "https://rp.example.com/cb",
                Map.of(EXPIRATION, Instant.now().plusSeconds(2).getEpochSecond()));

        assertThat(workflow.abort("state-1")).isPresent();
    }

    @Test
    void abort_qrExpiredWhileTheMethodSelectionLasts_isStillALoginInProgress() {
        // The person may still ask for a new QR or change method (PRD EUD-296 AC-17): only its browser cancels it
        cacheLogin("state-1", "https://rp.example.com/cb", Map.of(
                EXPIRATION, Instant.now().minusSeconds(1).getEpochSecond(),
                LOGIN_RENEWABLE_UNTIL, Instant.now().plusSeconds(120).getEpochSecond(),
                BROWSER_BINDING_HASH, "binding-hash"));

        assertThat(workflow.abort("state-1", "another-hash")).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull();
        assertThat(workflow.abort("state-1", "binding-hash")).get().asString()
                .contains("error_description=login_cancelled");
    }

    @Test
    void abort_qrAndMethodSelectionBothExpired_isATimeout() {
        cacheLogin("state-1", "https://rp.example.com/cb", Map.of(
                EXPIRATION, Instant.now().minusSeconds(1).getEpochSecond(),
                LOGIN_RENEWABLE_UNTIL, Instant.now().minusSeconds(1).getEpochSecond(),
                BROWSER_BINDING_HASH, "binding-hash"));

        assertThat(workflow.abort("state-1")).get().asString().contains("error_description=login_timeout");
    }

    @Test
    void abort_loginWithoutExpiration_isRejected() {
        cacheLogin("state-1", "https://rp.example.com/cb", Map.of());

        assertThat(workflow.abort("state-1")).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull();
    }

    @Test
    void abort_pendingLogin_returnsRelyingPartyRedirectWithAccessDenied() {
        cacheExpiredLogin("state-1", "https://marketplace.example.com/callback");

        Optional<String> result = workflow.abort("state-1");

        assertThat(result).contains(
                "https://marketplace.example.com/callback?error=access_denied&error_description=login_timeout&state=state-1"
                        + ISS_PARAM);
    }

    @Test
    void abort_redirectUriWithQuery_appendsParamsWithAmpersand() {
        cacheExpiredLogin("state-1", "https://rp.example.com/cb?tenant=dome");

        Optional<String> result = workflow.abort("state-1");

        assertThat(result).contains(
                "https://rp.example.com/cb?tenant=dome&error=access_denied&error_description=login_timeout&state=state-1"
                        + ISS_PARAM);
    }

    @Test
    void abort_stateWithReservedCharacters_isUrlEncoded() {
        cacheExpiredLogin("a b&c=d", "https://rp.example.com/cb");

        Optional<String> result = workflow.abort("a b&c=d");

        assertThat(result).hasValueSatisfying(url -> assertThat(url).endsWith("&state=a+b%26c%3Dd" + ISS_PARAM));
    }

    @Test
    void abort_removesPendingLogin_soItCannotBeCompletedOrAbortedAgain() {
        cacheExpiredLogin("state-1", "https://rp.example.com/cb");

        workflow.abort("state-1");

        assertThat(cache.getIfPresent("state-1")).isNull();
        assertThat(workflow.abort("state-1")).isEmpty();
    }

    @Test
    void abort_unknownState_returnsEmpty() {
        assertThat(workflow.abort("unknown")).isEmpty();
    }

    @Test
    void abort_afterPresentationTookTheLogin_returnsEmpty() {
        cacheExpiredLogin("state-1", "https://rp.example.com/cb");
        cache.remove("state-1"); // the wallet presentation is completing this login

        assertThat(workflow.abort("state-1")).isEmpty();
    }

    @Test
    void abort_loginReplacedByASameBrowserRetryAfterTheCheck_leavesTheFreshLogin() {
        cacheExpiredLogin("state-1", "https://rp.example.com/cb");
        OAuth2AuthorizationRequest checked = cache.getIfPresent("state-1");
        // A same-browser /authorize retry lands between abort's expiry check and its removal.
        CacheStore<OAuth2AuthorizationRequest> racingCache = spy(cache);
        doAnswer(invocation -> {
            cacheLogin("state-1", "https://rp.example.com/cb",
                    Map.of(EXPIRATION, Instant.now().plusSeconds(120).getEpochSecond()));
            return checked;
        }).when(racingCache).getIfPresent("state-1");

        assertThat(new AbortLoginWorkflow(racingCache).abort("state-1")).isEmpty();
        assertThat(cache.getIfPresent("state-1")).isNotNull().isNotSameAs(checked);
    }

    @Nested
    @DisplayName("login expired on the method selection")
    class ExpiredOnTheMethodSelection {

        private static final long SELECTION_TIMEOUT_SECONDS = 600;
        private static final long RETENTION_SECONDS = SELECTION_TIMEOUT_SECONDS + 600;

        private final AtomicLong nanos = new AtomicLong();
        private CacheStore<OAuth2AuthorizationRequest> retainedCache;
        private AbortLoginWorkflow retainedWorkflow;

        @BeforeEach
        void setUpRetainedCache() {
            Ticker ticker = new Ticker() {
                @Override
                public long read() {
                    return nanos.get();
                }
            };
            retainedCache = new CacheStore<>(CacheBuilder.newBuilder()
                    .expireAfterWrite(RETENTION_SECONDS, TimeUnit.SECONDS)
                    .ticker(ticker)
                    .build());
            retainedWorkflow = new AbortLoginWorkflow(retainedCache);
        }

        private void cacheLoginExpiredOnTheSelection() {
            retainedCache.add("state-1", OAuth2AuthorizationRequest.authorizationCode()
                    .authorizationUri(ISSUER)
                    .clientId("issuance-portal")
                    .redirectUri("https://portal.example.com/callback")
                    .state("state-1")
                    .additionalParameters(Map.of(EXPIRATION,
                            Instant.now().minusSeconds(1).getEpochSecond()))
                    .build());
        }

        @Test
        void abort_expiredLoginStillWithinTheRetentionMargin_returnsAccessDeniedToTheApplication() {
            // Arrange
            cacheLoginExpiredOnTheSelection();
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(RETENTION_SECONDS - 1));

            // Act
            Optional<String> result = retainedWorkflow.abort("state-1");

            // Assert
            assertThat(result).contains(
                    "https://portal.example.com/callback?error=access_denied&error_description=login_timeout&state=state-1"
                            + ISS_PARAM);
        }

        @Test
        void abort_expiredLoginPastTheRetentionMargin_returnsEmpty() {
            // Arrange
            cacheLoginExpiredOnTheSelection();
            nanos.addAndGet(TimeUnit.SECONDS.toNanos(RETENTION_SECONDS + 1));

            // Act
            Optional<String> result = retainedWorkflow.abort("state-1");

            // Assert
            assertThat(result).isEmpty();
        }

        @Test
        void abort_expiredLoginWithoutTheBrowserBindingCookie_returnsAccessDeniedToTheApplication() {
            // Arrange
            cacheLoginExpiredOnTheSelection();

            // Act
            Optional<String> result = retainedWorkflow.abort("state-1", null);

            // Assert
            assertThat(result).hasValueSatisfying(url -> assertThat(url).contains("error=access_denied"));
        }
    }
}
