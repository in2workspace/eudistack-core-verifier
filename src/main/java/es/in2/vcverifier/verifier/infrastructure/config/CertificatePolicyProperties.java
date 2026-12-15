package es.in2.vcverifier.verifier.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;
import java.util.regex.Pattern;

@ConfigurationProperties(prefix = "verifier.certificate-login.certificate-policies")
public record CertificatePolicyProperties(
        List<String> representative,
        List<String> entityLinkedAccepted
) {

    private static final Pattern OID = Pattern.compile("[0-2](\\.(0|[1-9]\\d*))+");

    public CertificatePolicyProperties {
        representative = validated("representative", representative);
        entityLinkedAccepted = validated("entity-linked-accepted", entityLinkedAccepted);
    }

    private static List<String> validated(String list, List<String> oids) {
        if (oids == null) {
            return List.of();
        }
        List<String> trimmed = oids.stream().map(oid -> oid == null ? "" : oid.trim()).toList();
        for (String oid : trimmed) {
            if (!OID.matcher(oid).matches()) {
                throw new IllegalArgumentException("verifier.certificate-login.certificate-policies." + list
                        + " has a malformed OID: '" + oid + "'");
            }
        }
        return trimmed;
    }
}
