package es.in2.vcverifier.verifier.domain.exception;

/** The credential is valid, but its schema profile does not allow the grant it was presented for. */
public class CredentialNotEligibleException extends RuntimeException {

    public static final String REASON = "CREDENTIAL_NOT_ELIGIBLE";

    public CredentialNotEligibleException(String message) {
        super(message);
    }
}
