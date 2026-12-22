package es.in2.vcverifier.shared.domain.util;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;
import static org.assertj.core.api.Assertions.assertThat;

class LoginLifetimeTest {

    private static final long NOW = 1_000_000L;

    @Test
    void openStep_isOpen() {
        assertThat(LoginLifetime.isOpenForMethodChoice(Map.of(EXPIRATION, NOW + 1), NOW)).isTrue();
    }

    @Test
    void expiredStepWithoutSelectionTime_isClosed() {
        assertThat(LoginLifetime.isOpenForMethodChoice(Map.of(EXPIRATION, NOW), NOW)).isFalse();
    }

    @Test
    void expiredQrWhileTheSelectionLasts_isOpen() {
        assertThat(LoginLifetime.isOpenForMethodChoice(
                Map.of(EXPIRATION, NOW - 1, LOGIN_RENEWABLE_UNTIL, NOW + 1), NOW)).isTrue();
    }

    @Test
    void qrStillValidAfterTheSelectionEnded_isOpen() {
        assertThat(LoginLifetime.isOpenForMethodChoice(
                Map.of(EXPIRATION, NOW + 1, LOGIN_RENEWABLE_UNTIL, NOW - 1), NOW)).isTrue();
    }

    @Test
    void bothEnded_isClosed() {
        assertThat(LoginLifetime.isOpenForMethodChoice(
                Map.of(EXPIRATION, NOW - 1, LOGIN_RENEWABLE_UNTIL, NOW), NOW)).isFalse();
    }

    @Test
    void withoutExpiration_isClosed() {
        assertThat(LoginLifetime.isOpenForMethodChoice(Map.of(LOGIN_RENEWABLE_UNTIL, NOW + 100), NOW)).isFalse();
    }
}
