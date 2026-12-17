package es.in2.vcverifier.verifier.infrastructure.adapter.trustvalidation;

import es.in2.vcverifier.verifier.domain.model.CertificateKind;
import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateTrust;
import es.in2.vcverifier.verifier.infrastructure.config.NotifiedEidProperties.NotifiedEid;

import java.util.List;
import java.util.Set;

final class NotifiedEidRule {

    private NotifiedEidRule() {
    }

    static CertificateTrust apply(List<String> policies, boolean linkedToEntity, Set<String> trustServiceProviders,
                                  List<NotifiedEid> schemes) {
        return schemes.stream()
                .filter(scheme -> issuedBy(scheme, trustServiceProviders))
                .filter(scheme -> policies.stream().anyMatch(policy -> scheme.policies().stream()
                        .anyMatch(branch -> CertificateTypeRule.inBranch(policy, branch))))
                .findFirst()
                .<CertificateTrust>map(scheme -> linkedToEntity
                        ? new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_NATURAL_PERSON)
                        : new CertificateTrust.Trusted(scheme.level(), scheme.amr(), CertificateKind.DNIE))
                .orElseGet(() -> new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_QUALIFIED));
    }

    static boolean issuedByAny(Set<String> trustServiceProviders, List<NotifiedEid> schemes) {
        return schemes.stream().anyMatch(scheme -> issuedBy(scheme, trustServiceProviders));
    }

    private static boolean issuedBy(NotifiedEid scheme, Set<String> trustServiceProviders) {
        return scheme.trustServiceProviders().stream().anyMatch(trustServiceProviders::contains);
    }
}
