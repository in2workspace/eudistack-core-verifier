package es.in2.vcverifier.verifier.infrastructure.adapter.trustvalidation;

import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateTrust;
import es.in2.vcverifier.verifier.infrastructure.config.CertificatePolicyProperties;

import java.util.List;

final class CertificateTypeRule {

    private CertificateTypeRule() {
    }

    static CertificateTrust apply(CertificateTrust trust, boolean linkedToEntity, List<String> policies,
                                  CertificatePolicyProperties lists) {
        if (!(trust instanceof CertificateTrust.Trusted)) {
            return trust;
        }
        if (anyInBranches(policies, lists.representative())) {
            return new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE);
        }
        if (!linkedToEntity || anyInBranches(policies, lists.entityLinkedAccepted())) {
            return trust;
        }
        return new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE);
    }

    static boolean inBranch(String policy, String branch) {
        return policy.equals(branch) || policy.startsWith(branch + ".");
    }

    private static boolean anyInBranches(List<String> policies, List<String> branches) {
        return policies.stream().anyMatch(policy -> branches.stream().anyMatch(branch -> inBranch(policy, branch)));
    }
}
