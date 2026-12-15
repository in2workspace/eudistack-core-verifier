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
    void missingLists_areEmpty() {
        CertificatePolicyProperties properties = new CertificatePolicyProperties(null, null);

        assertThat(properties.representative()).isEmpty();
        assertThat(properties.entityLinkedAccepted()).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "2", "2.16.", "2.16..724", "3.1.2", "2.016.724", "1.3.6.1.x", "OID 2.16.724"})
    void malformedOid_isRefusedWithTheListAndTheValue(String oid) {
        List<String> representative = List.of(oid);
        List<String> accepted = List.of();

        assertThatThrownBy(() -> new CertificatePolicyProperties(representative, accepted))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("representative")
                .hasMessageContaining("'" + oid.trim() + "'");
    }

    @Test
    void nullOid_isRefused() {
        List<String> representative = List.of();
        List<String> withNull = new ArrayList<>(Arrays.asList("1.3.6.1.4.1.13177.10.1.2", null));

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
