package es.in2.vcverifier.verifier.domain.model;

public enum CertificateLoginReason {

    CERTIFICATE_MISSING("CertificateMissing"),
    LOGIN_NOT_FOUND("LoginNotFound"),
    LEVEL_NOT_MET("LevelNotMet"),
    CERTIFICATE_NOT_NATURAL_PERSON("CertificateNotNaturalPerson"),
    CERTIFICATE_REPRESENTATIVE("CertificateRepresentative"),
    CERTIFICATE_NOT_QUALIFIED("CertificateNotQualified"),
    CERTIFICATE_REVOKED("CertificateRevoked"),
    CERTIFICATE_EXPIRED("CertificateExpired"),
    VALIDATION_UNAVAILABLE("ValidationUnavailable"),
    INTERNAL_ERROR("InternalError");

    private final String value;

    CertificateLoginReason(String value) {
        this.value = value;
    }

    public String value() {
        return value;
    }
}
