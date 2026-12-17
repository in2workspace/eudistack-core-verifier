package es.in2.vcverifier.verifier.infrastructure.config;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "verifier.certificate-login")
public record NotifiedEidProperties(List<NotifiedEid> notifiedEid) {

    private static final String PREFIX = "verifier.certificate-login.notified-eid";

    public NotifiedEidProperties {
        notifiedEid = notifiedEid == null ? List.of() : List.copyOf(notifiedEid);
    }

    public record NotifiedEid(
            String name,
            List<String> policies,
            List<String> trustServiceProviders,
            AssuranceLevel level,
            List<String> amr
    ) {

        public NotifiedEid {
            if (name == null || name.isBlank()) {
                throw new IllegalArgumentException(PREFIX + " has a scheme without a name");
            }
            name = name.trim();
            policies = policies(name, policies);
            trustServiceProviders = texts(name, "trust-service-providers", trustServiceProviders);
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
