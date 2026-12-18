package es.in2.vcverifier.verifier.infrastructure.config;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;
import java.util.Set;

@ConfigurationProperties(prefix = "verifier.certificate-login")
public record NotifiedEidProperties(List<NotifiedEid> notifiedEid) {

    private static final String PREFIX = "verifier.certificate-login.notified-eid";

    public NotifiedEidProperties {
        notifiedEid = notifiedEid == null ? List.of() : List.copyOf(notifiedEid);
    }

    public record NotifiedEid(
            String name,
            List<String> policies,
            String tspId,
            AssuranceLevel level,
            List<String> amr
    ) {

        private static final Set<String> TSP_ID_TYPES = Set.of("VAT", "NTR", "PSD", "LEI");

        public NotifiedEid {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException(PREFIX + " has a scheme without a name");
            }
            name = name.trim();
            policies = policies(name, policies);
            tspId = tspId(name, tspId);
            if (level == null) {
                throw new IllegalArgumentException(PREFIX + " '" + name + "' has no level");
            }
            amr = texts(name, "amr", amr);
        }

        private static List<String> policies(String name, List<String> policies) {
            List<String> trimmed = texts(name, "policies", policies);
            for (String policy : trimmed) {
                if (!CertificatePolicyProperties.isOid(policy)) {
                    throw new IllegalArgumentException(PREFIX + " '" + name + "' has a malformed OID: '" + policy + "'");
                }
            }
            return trimmed;
        }

        private static String tspId(String name, String tspId) {
            if (tspId == null || tspId.isBlank()) {
                throw new IllegalArgumentException(PREFIX + " '" + name + "' has no tsp-id");
            }
            String trimmed = tspId.trim();
            if (!isTspId(trimmed)) {
                throw new IllegalArgumentException(PREFIX + " '" + name + "' has a malformed tsp-id: '" + trimmed + "'");
            }
            return trimmed;
        }

        static boolean isTspId(String value) {
            if (value.length() < 7 || value.charAt(5) != '-' || !TSP_ID_TYPES.contains(value.substring(0, 3))) {
                return false;
            }
            boolean country = isUpperLetter(value.charAt(3)) && isUpperLetter(value.charAt(4));
            String identifier = value.substring(6);
            return country && isAlphanumeric(identifier.charAt(0))
                    && identifier.chars().allMatch(c -> isAlphanumeric(c) || c == '-');
        }

        private static boolean isUpperLetter(int c) {
            return c >= 'A' && c <= 'Z';
        }

        private static boolean isAlphanumeric(int c) {
            return isUpperLetter(c) || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
        }

        private static List<String> texts(String name, String list, List<String> values) {
            if (values == null || values.isEmpty()) {
                throw new IllegalArgumentException(PREFIX + " '" + name + "' has no " + list);
            }
            List<String> trimmed = values.stream().map(value -> value == null ? "" : value.trim()).toList();
            if (trimmed.contains("")) {
                throw new IllegalArgumentException(PREFIX + " '" + name + "' has a blank value in " + list);
            }
            return trimmed;
        }
    }
}
