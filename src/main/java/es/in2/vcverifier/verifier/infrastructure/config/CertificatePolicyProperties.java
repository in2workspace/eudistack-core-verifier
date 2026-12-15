package es.in2.vcverifier.verifier.infrastructure.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.Arrays;
import java.util.List;

@ConfigurationProperties(prefix = "verifier.certificate-login.certificate-policies")
public record CertificatePolicyProperties(
        List<String> representative,
        List<String> entityLinkedAccepted
) {

    private static final String PREFIX = "verifier.certificate-login.certificate-policies.";

    public CertificatePolicyProperties {
        representative = validated("representative", representative);
        entityLinkedAccepted = validated("entity-linked-accepted", entityLinkedAccepted);
        if (representative.isEmpty()) {
            throw new IllegalArgumentException(PREFIX + "representative cannot be empty");
        }
        for (String accepted : entityLinkedAccepted) {
            for (String excluded : representative) {
                if (excluded.equals(accepted) || excluded.startsWith(accepted + ".")) {
                    throw new IllegalArgumentException(PREFIX + "entity-linked-accepted '" + accepted
                            + "' covers the representative policy '" + excluded + "'");
                }
            }
        }
    }

    private static List<String> validated(String list, List<String> oids) {
        if (oids == null) {
            return List.of();
        }
        List<String> trimmed = oids.stream().map(oid -> oid == null ? "" : oid.trim()).toList();
        for (String oid : trimmed) {
            if (!isOid(oid)) {
                throw new IllegalArgumentException(PREFIX + list + " has a malformed OID: '" + oid + "'");
            }
        }
        return trimmed;
    }

    private static boolean isOid(String oid) {
        String[] arcs = oid.split("\\.", -1);
        if (arcs.length < 2 || arcs[0].length() != 1 || arcs[0].charAt(0) > '2') {
            return false;
        }
        return Arrays.stream(arcs).allMatch(CertificatePolicyProperties::isArc);
    }

    private static boolean isArc(String arc) {
        return !arc.isEmpty()
                && arc.chars().allMatch(c -> c >= '0' && c <= '9')
                && (arc.length() == 1 || arc.charAt(0) != '0');
    }
}
