package es.in2.vcverifier.verifier.infrastructure.config;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.verifier.infrastructure.config.NotifiedEidProperties.NotifiedEid;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.autoconfigure.context.ConfigurationPropertiesAutoConfiguration;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.context.annotation.Configuration;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class NotifiedEidPropertiesTest {

    private static final String SCHEME = "verifier.certificate-login.notified-eid[0].";
    private static final List<String> POLICIES = List.of("2.16.724.1.2.2.2.4");
    private static final List<String> PROVIDERS = List.of("VATES-S2816015H");
    private static final List<String> HARDWARE_KEY = List.of("hwk");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ConfigurationPropertiesAutoConfiguration.class))
            .withUserConfiguration(Enabled.class);

    @Test
    void schemeInTheConfiguration_isReadAndTrimmed() {
        runner.withPropertyValues(
                        SCHEME + "name= dnie ",
                        SCHEME + "policies[0]= 2.16.724.1.2.2.2.4 ",
                        SCHEME + "trust-service-providers[0]= VATES-S2816015H ",
                        SCHEME + "level=substantial",
                        SCHEME + "amr[0]=hwk")
                .run(context -> {
                    NotifiedEid scheme = context.getBean(NotifiedEidProperties.class).notifiedEid().getFirst();
                    assertThat(scheme.name()).isEqualTo("dnie");
                    assertThat(scheme.policies()).containsExactly("2.16.724.1.2.2.2.4");
                    assertThat(scheme.trustServiceProviders()).containsExactly("VATES-S2816015H");
                    assertThat(scheme.level()).isEqualTo(AssuranceLevel.SUBSTANTIAL);
                    assertThat(scheme.amr()).containsExactly("hwk");
                });
    }

    @Test
    void missingList_hasNoScheme() {
        assertThat(new NotifiedEidProperties(null).notifiedEid()).isEmpty();
    }

    @Test
    void unknownLevelInTheConfiguration_stopsTheStartup() {
        runner.withPropertyValues(
                        SCHEME + "name=dnie",
                        SCHEME + "policies[0]=2.16.724.1.2.2.2.4",
                        SCHEME + "trust-service-providers[0]=VATES-S2816015H",
                        SCHEME + "level=low",
                        SCHEME + "amr[0]=hwk")
                .run(context -> assertThat(context).hasFailed());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "2", "2.16.", "3.1.2", "OID 2.16.724"})
    void malformedOid_isRefusedWithTheSchemeAndTheValue(String oid) {
        List<String> policies = new ArrayList<>(Arrays.asList("2.16.724.1.2.2.2.4", oid));

        assertThatThrownBy(() -> new NotifiedEid("dnie", policies, PROVIDERS, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("dnie");
    }

    @Test
    void schemeWithoutName_isRefused() {
        assertThatThrownBy(() -> new NotifiedEid(" ", POLICIES, PROVIDERS, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void schemeWithoutPolicies_isRefused() {
        List<String> none = List.of();

        assertThatThrownBy(() -> new NotifiedEid("dnie", none, PROVIDERS, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("policies");
    }

    @Test
    void schemeWithoutTrustServiceProviders_isRefused() {
        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, null, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("trust-service-providers");
    }

    @Test
    void schemeWithABlankTrustServiceProvider_isRefused() {
        List<String> providers = List.of("VATES-S2816015H", " ");

        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, providers, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("trust-service-providers");
    }

    @Test
    void schemeWithoutLevel_isRefused() {
        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, PROVIDERS, null, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("level");
    }

    @Test
    void schemeWithoutAmr_isRefused() {
        List<String> none = List.of();

        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, PROVIDERS, AssuranceLevel.SUBSTANTIAL, none))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("amr");
    }

    @Configuration
    @EnableConfigurationProperties(NotifiedEidProperties.class)
    static class Enabled {
    }
}
