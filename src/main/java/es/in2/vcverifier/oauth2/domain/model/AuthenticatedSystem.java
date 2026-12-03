package es.in2.vcverifier.oauth2.domain.model;

import com.fasterxml.jackson.databind.JsonNode;

/**
 * The system (machine) that authenticated with a verified attestation, as its attestation describes it
 * (EUD-299 AD-3). Only {@code clientId} is always known: a field the attestation does not carry, or carries
 * blank or as something other than text, is null.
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
        return value == null || value.isBlank() ? null : value;
    }
}
