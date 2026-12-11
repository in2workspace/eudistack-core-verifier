package es.in2.vcverifier.verifier.domain.service;

/**
 * Strategy port for verifying credential revocation status.
 * Each implementation handles a specific status list format
 * (e.g., BitstringStatusListEntry, TokenStatusListEntry).
 */
public interface CredentialStatusVerifier {

    /**
     * Returns whether this verifier supports the given credential status type.
     */
    boolean supports(String credentialStatusType);

    /**
     * Checks whether the credential at the given index in the status list is revoked.
     *
     * <p>The status list is accepted only when it is signed by the issuer of the attestation: its
     * certificate has the same holder ({@code organizationIdentifier}) as the attestation's issuer
     * (EUD-298 design AD-4). A list that is not, like one whose signature does not verify, cannot
     * tell the status of the attestation and the implementation throws.
     *
     * @param statusListUrl     the URL to fetch the status list credential
     * @param statusIndex       the index within the status list
     * @param expectedPurpose   the expected status purpose (e.g., "revocation")
     * @param attestationIssuer the issuer of the attestation: its {@code iss} (SD-JWT) or its
     *                          {@code issuer} (W3C), e.g. {@code did:elsi:VATES-B12345678}
     * @return true if the credential is revoked, false otherwise
     */
    boolean isRevoked(String statusListUrl, String statusIndex, String expectedPurpose, String attestationIssuer);
}
