package es.in2.vcverifier.verifier.infrastructure.adapter.trustvalidation;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.verifier.domain.model.CertificateLoginReason;
import es.in2.vcverifier.verifier.domain.model.CertificateTrust;
import es.in2.vcverifier.verifier.infrastructure.config.CertificatePolicyProperties;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CertificateTypeRuleTest {

    private static final CertificatePolicyProperties LISTS = new CertificatePolicyProperties(
            List.of("2.16.724.1.3.5.8", "2.16.724.1.3.5.9", "1.3.6.1.4.1.5734.3.11", "1.3.6.1.4.1.13177.10.1.11"),
            List.of("1.3.6.1.4.1.5734.3.17.2", "1.3.6.1.4.1.13177.10.1.2"));
    private static final CertificateTrust HIGH = new CertificateTrust.Trusted(AssuranceLevel.HIGH, List.of("hwk"));
    private static final CertificateTrust SUBSTANTIAL =
            new CertificateTrust.Trusted(AssuranceLevel.SUBSTANTIAL, List.of("swk"));
    private static final CertificateTrust REPRESENTATIVE =
            new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_REPRESENTATIVE);
    private static final String QCP_N = "0.4.0.194112.1.0";

    @Test
    void personWithoutEntity_keepsItsLevel() {
        assertThat(CertificateTypeRule.apply(HIGH, false, List.of("1.3.6.1.4.1.5734.3.10.1", QCP_N), LISTS))
                .isEqualTo(HIGH);
    }

    @Test
    void personWithoutEntityOrPolicies_keepsItsLevel() {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, false, List.of(), LISTS)).isEqualTo(SUBSTANTIAL);
    }

    @ParameterizedTest
    @CsvSource({
            "1.3.6.1.4.1.13177.10.1.2.2, Firmaprofesional corporate of CGCOM",
            "1.3.6.1.4.1.5734.3.17.2, FNMT public employee"
    })
    void entityLinkedWithAnAcceptedPolicy_keepsItsLevel(String policy, String description) {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, true, List.of(policy, QCP_N), LISTS))
                .as(description)
                .isEqualTo(SUBSTANTIAL);
    }

    @ParameterizedTest
    @CsvSource({
            "2.16.724.1.3.5.8, Spanish representative of a legal person",
            "2.16.724.1.3.5.9, Spanish representative of an entity without legal personality",
            "1.3.6.1.4.1.5734.3.11.2, FNMT representative",
            "1.3.6.1.4.1.13177.10.1.11.1, Firmaprofesional legal representative"
    })
    void representativePolicy_isRejectedAsRepresentative(String policy, String description) {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, true, List.of(policy, QCP_N), LISTS))
                .as(description)
                .isEqualTo(REPRESENTATIVE);
    }

    @Test
    void representativePolicyWithoutEntityInTheSubject_isRejectedAsRepresentative() {
        assertThat(CertificateTypeRule.apply(HIGH, false, List.of("2.16.724.1.3.5.8"), LISTS))
                .isEqualTo(REPRESENTATIVE);
    }

    @Test
    void representativePolicyWinsOverAnAcceptedOne() {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, true,
                List.of("1.3.6.1.4.1.13177.10.1.2.2", "2.16.724.1.3.5.8"), LISTS))
                .isEqualTo(REPRESENTATIVE);
    }

    @Test
    void entityLinkedFromAnUnknownProvider_isRejectedAsRepresentative() {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, true, List.of("1.3.6.1.4.1.18332.3.4.1.6.22", QCP_N), LISTS))
                .isEqualTo(REPRESENTATIVE);
    }

    @Test
    void entityLinkedWithoutPolicies_isRejectedAsRepresentative() {
        assertThat(CertificateTypeRule.apply(SUBSTANTIAL, true, List.of(), LISTS)).isEqualTo(REPRESENTATIVE);
    }

    @Test
    void rejectedQualification_isKept() {
        CertificateTrust seal = new CertificateTrust.Rejected(CertificateLoginReason.CERTIFICATE_NOT_NATURAL_PERSON);

        assertThat(CertificateTypeRule.apply(seal, true, List.of("2.16.724.1.3.5.8"), LISTS)).isEqualTo(seal);
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.3.6.1.4.1.13177.10.1.2", "1.3.6.1.4.1.13177.10.1.2.2", "1.3.6.1.4.1.13177.10.1.2.2.1"})
    void inBranch_acceptsTheOidAndItsSubBranches(String policy) {
        assertThat(CertificateTypeRule.inBranch(policy, "1.3.6.1.4.1.13177.10.1.2")).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.3.6.1.4.1.13177.10.1.21", "1.3.6.1.4.1.13177.10.1", "1.3.6.1.4.1.13177.10.1.20.2"})
    void inBranch_rejectsATextPrefixThatIsNotASubBranch(String policy) {
        assertThat(CertificateTypeRule.inBranch(policy, "1.3.6.1.4.1.13177.10.1.2")).isFalse();
    }
}
