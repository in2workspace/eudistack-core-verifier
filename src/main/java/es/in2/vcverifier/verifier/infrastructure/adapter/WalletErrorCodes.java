package es.in2.vcverifier.verifier.infrastructure.adapter;

import org.springframework.security.oauth2.core.OAuth2ErrorCodes;

import java.util.Map;
import java.util.Optional;

/**
 * Closed set of RFC 6749 section 4.1.2.1 error codes a wallet error may be passed on as.
 * A wallet-supplied code never travels further than this class: callers receive one of the constants.
 */
public final class WalletErrorCodes {

    private static final Map<String, String> KNOWN = Map.of(
            OAuth2ErrorCodes.INVALID_REQUEST, OAuth2ErrorCodes.INVALID_REQUEST,
            OAuth2ErrorCodes.UNAUTHORIZED_CLIENT, OAuth2ErrorCodes.UNAUTHORIZED_CLIENT,
            OAuth2ErrorCodes.ACCESS_DENIED, OAuth2ErrorCodes.ACCESS_DENIED,
            OAuth2ErrorCodes.UNSUPPORTED_RESPONSE_TYPE, OAuth2ErrorCodes.UNSUPPORTED_RESPONSE_TYPE,
            OAuth2ErrorCodes.INVALID_SCOPE, OAuth2ErrorCodes.INVALID_SCOPE,
            OAuth2ErrorCodes.SERVER_ERROR, OAuth2ErrorCodes.SERVER_ERROR,
            OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE, OAuth2ErrorCodes.TEMPORARILY_UNAVAILABLE);

    private WalletErrorCodes() {
    }

    /**
     * Normalizes the raw wallet error.
     *
     * @return empty when no error was sent (null or blank); the matching constant for a known code;
     *         {@code access_denied} for any other value, which is never echoed.
     */
    public static Optional<String> normalize(String walletError) {
        if (walletError == null || walletError.isBlank()) {
            return Optional.empty();
        }
        return Optional.of(KNOWN.getOrDefault(walletError, OAuth2ErrorCodes.ACCESS_DENIED));
    }
}
