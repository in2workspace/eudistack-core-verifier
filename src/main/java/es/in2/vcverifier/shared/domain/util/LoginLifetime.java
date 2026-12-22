package es.in2.vcverifier.shared.domain.util;

import java.util.Map;

import static es.in2.vcverifier.shared.domain.util.Constants.EXPIRATION;
import static es.in2.vcverifier.shared.domain.util.Constants.LOGIN_RENEWABLE_UNTIL;

/**
 * How long a pending login stays open for the person to choose or change the login method.
 *
 * <p>{@code EXPIRATION} is the end of the current step: the method selection, or the wallet request once the
 * wallet was chosen. When the wallet request expires before the method selection ends
 * ({@code LOGIN_RENEWABLE_UNTIL}), the login is still open: the person may ask for a new QR or change to
 * another method (PRD EUD-296 AC-17). A wallet answer is still checked against {@code EXPIRATION} only.
 */
public final class LoginLifetime {

    private LoginLifetime() {
    }

    /**
     * Whether a login with these parameters is open for choosing or changing the method at {@code nowEpochSecond}:
     * before the later of {@code EXPIRATION} and {@code LOGIN_RENEWABLE_UNTIL}. Without {@code EXPIRATION} it is
     * closed; a login cached without {@code LOGIN_RENEWABLE_UNTIL} (by an earlier version) ends at {@code EXPIRATION}.
     */
    public static boolean isOpenForMethodChoice(Map<String, Object> parameters, long nowEpochSecond) {
        if (!(parameters.get(EXPIRATION) instanceof Number expiration)) {
            return false;
        }
        long openUntil = parameters.get(LOGIN_RENEWABLE_UNTIL) instanceof Number renewableUntil
                ? Math.max(expiration.longValue(), renewableUntil.longValue())
                : expiration.longValue();
        return nowEpochSecond < openUntil;
    }
}
