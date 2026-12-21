package es.in2.vcverifier.verifier.infrastructure.adapter;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.assertj.core.api.Assertions.assertThat;

class WalletErrorCodesTest {

    @ParameterizedTest
    @ValueSource(strings = {"invalid_request", "unauthorized_client", "access_denied", "unsupported_response_type",
            "invalid_scope", "server_error", "temporarily_unavailable"})
    void normalize_knownCode_returnsTheSameCode(String code) {
        assertThat(WalletErrorCodes.normalize(code)).contains(code);
    }

    @Test
    void normalize_unknownCode_returnsAccessDenied() {
        assertThat(WalletErrorCodes.normalize("vp_formats_not_supported<img>")).contains("access_denied");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" ", "\t"})
    void normalize_nullOrBlank_returnsEmpty(String value) {
        assertThat(WalletErrorCodes.normalize(value)).isEmpty();
    }
}
