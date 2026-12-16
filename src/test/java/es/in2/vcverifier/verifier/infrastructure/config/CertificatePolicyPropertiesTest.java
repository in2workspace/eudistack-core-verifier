package es.in2.vcverifier.verifier.infrastructure.config;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.context.ConfigurationPropertiesAutoConfiguration;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CertificatePolicyPropertiesTest {

    private static final String REPRESENTATIVE = "2.16.724.1.3.5.8";
    private static final String CORPORATE = "1.3.6.1.4.1.13177.10.1.2";

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ConfigurationPropertiesAutoConfiguration.class))
            .withUserConfiguration(Enabled.class);

    @Test
    void bothLists_areReadAndTrimmed() {
        CertificatePolicyProperties properties = new CertificatePolicyProperties(
                List.of(" 2.16.724.1.3.5.8 "), List.of("1.3.6.1.4.1.13177.10.1.2"));

        assertThat(properties.representative()).containsExactly("2.16.724.1.3.5.8");
        assertThat(properties.entityLinkedAccepted()).containsExactly("1.3.6.1.4.1.13177.10.1.2");
    }

    @Test
    void missingAcceptedList_isEmpty() {
        CertificatePolicyProperties properties = new CertificatePolicyProperties(List.of(REPRESENTATIVE), null);

        assertThat(properties.entityLinkedAccepted()).isEmpty();
    }

    @Test
    void missingRepresentativeList_isRefused() {
        List<String> accepted = List.of(CORPORATE);

        assertThatThrownBy(() -> new CertificatePolicyProperties(null, accepted))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("representative cannot be empty");
    }

    @Test
    void emptyRepresentativeList_isRefused() {
        List<String> representative = List.of();
        List<String> accepted = List.of(CORPORATE);

        assertThatThrownBy(() -> new CertificatePolicyProperties(representative, accepted))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("representative cannot be empty");
    }

    @ParameterizedTest
    @ValueSource(strings = {"2.16.724.1.3.5.8", "2.16.724.1.3.5", "2.16"})
    void acceptedBranchCoveringARepresentativePolicy_isRefused(String accepted) {
        List<String> representative = List.of(REPRESENTATIVE);
        List<String> acceptedList = List.of(accepted);

        assertThatThrownBy(() -> new CertificatePolicyProperties(representative, acceptedList))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("'" + accepted + "'")
                .hasMessageContaining("'" + REPRESENTATIVE + "'");
    }

    @ParameterizedTest
    @ValueSource(strings = {"2.16.724.1.3.5.8.1", "2.16.724.1.3.5.80", "1.3.6.1.4.1.13177.10.1.2"})
    void acceptedBranchNotCoveringARepresentativePolicy_isAllowed(String accepted) {
        CertificatePolicyProperties properties =
                new CertificatePolicyProperties(List.of(REPRESENTATIVE), List.of(accepted));

        assertThat(properties.entityLinkedAccepted()).containsExactly(accepted);
    }

    @Test
    void emptyRepresentativeListInTheConfiguration_stopsTheStartup() {
        runner.withPropertyValues("verifier.certificate-login.certificate-policies.representative=")
                .run(context -> assertThat(context).hasFailed());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "2", "2.16.", "2.16..724", "3.1.2", "2.016.724", "1.3.6.1.x", "OID 2.16.724"})
    void malformedOid_isRefusedWithTheListAndTheValue(String oid) {
        List<String> representative = List.of(REPRESENTATIVE, oid);
        List<String> accepted = List.of();

        assertThatThrownBy(() -> new CertificatePolicyProperties(representative, accepted))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("representative")
                .hasMessageContaining("'" + oid.trim() + "'");
    }

    @Test
    void nullOid_isRefused() {
        List<String> representative = List.of(REPRESENTATIVE);
        List<String> withNull = new ArrayList<>(Arrays.asList(CORPORATE, null));

        assertThatThrownBy(() -> new CertificatePolicyProperties(representative, withNull))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("entity-linked-accepted");
    }

    @Test
    void malformedOidInTheConfiguration_stopsTheStartup() {
        runner.withPropertyValues("verifier.certificate-login.certificate-policies.representative[0]=2.16.x")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void validConfiguration_isBound() {
        runner.withPropertyValues(
                        "verifier.certificate-login.certificate-policies.representative[0]=2.16.724.1.3.5.8",
                        "verifier.certificate-login.certificate-policies.entity-linked-accepted[0]=1.3.6.1.4.1.13177.10.1.2")
                .run(context -> assertThat(context.getBean(CertificatePolicyProperties.class).entityLinkedAccepted())
                        .containsExactly("1.3.6.1.4.1.13177.10.1.2"));
    }

    @Configuration
    @EnableConfigurationProperties(CertificatePolicyProperties.class)
    static class Enabled {
    }
}
