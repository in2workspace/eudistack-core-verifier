package es.in2.vcverifier.oauth2.domain.model;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.regex.Pattern;

/**
 * The system (machine) that authenticated with a verified attestation, as its attestation describes it
 * (EUD-299 AD-3). Only {@code clientId} is always known: a field the attestation does not carry, or carries as
 * something the audit trail cannot hold, is null. Without its trace the system would get no token, so an odd text
 * must not stop the trace.
 */
public record AuthenticatedSystem(
        String clientId,
        String name,
        String organization,
        String attestationId,
        String attestationType
) {

    private static final String MANDATE = "/credentialSubject/mandate";

    /**
     * Letters, marks, digits, punctuation, symbols and spaces, with a letter or a digit at least (SEC-11). Unicode
     * takes for letters, marks or symbols some characters that cannot be seen: fillers, variation selectors and
     * two blank hieroglyphs. No more than four marks in a row: more are piled on the letter and drawn over the
     * lines above and below it.
     */
    private static final Pattern PLAIN_TEXT = Pattern.compile("(?=.{0,255}[\\p{L}\\p{N}])(?!.*\\p{M}{5})"
            + "[\\p{L}\\p{M}\\p{N}\\p{P}\\p{S}\\p{Zs}&&[^\\u034F\\u115F\\u1160\\u17B4\\u17B5\\u180B-\\u180D\\u180F"
            + "\\u2800\\u3164\\uFE00-\\uFE0F\\uFFA0\\x{13441}\\x{13442}\\x{E0100}-\\x{E01EF}]]{1,256}");

    /** The audit starter refuses an event that carries a JWT. Same shape as its {@code AuditDraftGuard}. */
    private static final Pattern JWT =
            Pattern.compile("(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*");

    /**
     * @param credential the credential already verified: the {@code vc} object in VCDM 1.1, the whole payload
     *                   in VCDM 2.0
     */
    public static AuthenticatedSystem from(String clientId, JsonNode credential, String attestationType) {
        return new AuthenticatedSystem(
                clientId,
                // mandatee.serviceId is an identifier, so it is never taken as the name.
                firstText(credential, MANDATE + "/mandatee/domain", MANDATE + "/mandatee/serviceName"),
                firstText(credential, MANDATE + "/mandator/organizationIdentifier"),
                firstText(credential, "/id", "/jti"),
                textOrNull(attestationType));
    }

    private static String firstText(JsonNode credential, String... pointers) {
        for (String pointer : pointers) {
            String value = textOrNull(credential.at(pointer).textValue());
            if (value != null) {
                return value;
            }
        }
        return null;
    }

    private static String textOrNull(String value) {
        return value == null || value.isBlank() || !PLAIN_TEXT.matcher(value).matches() || JWT.matcher(value).find()
                ? null
                : value;
    }
}
