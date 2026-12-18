package es.in2.vcverifier.verifier.infrastructure.config;

import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.verifier.infrastructure.config.NotifiedEidProperties.NotifiedEid;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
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
    private static final String POLICE = "VATES-S2816015H";
    private static final List<String> HARDWARE_KEY = List.of("hwk");

    private final ApplicationContextRunner runner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(ConfigurationPropertiesAutoConfiguration.class))
            .withUserConfiguration(Enabled.class);

    @Test
    void schemeInTheConfiguration_isReadAndTrimmed() {
        runner.withPropertyValues(
                        SCHEME + "name= dnie ",
                        SCHEME + "policies[0]= 2.16.724.1.2.2.2.4 ",
                        SCHEME + "tsp-id= VATES-S2816015H ",
                        SCHEME + "level=substantial",
                        SCHEME + "amr[0]=hwk")
                .run(context -> {
                    NotifiedEid scheme = context.getBean(NotifiedEidProperties.class).notifiedEid().getFirst();
                    assertThat(scheme.name()).isEqualTo("dnie");
                    assertThat(scheme.policies()).containsExactly("2.16.724.1.2.2.2.4");
                    assertThat(scheme.tspId()).isEqualTo("VATES-S2816015H");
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
                        SCHEME + "tsp-id=VATES-S2816015H",
                        SCHEME + "level=low",
                        SCHEME + "amr[0]=hwk")
                .run(context -> assertThat(context).hasFailed());
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "2", "2.16.", "3.1.2", "OID 2.16.724"})
    void malformedOid_isRefusedWithTheSchemeAndTheValue(String oid) {
        List<String> policies = new ArrayList<>(Arrays.asList("2.16.724.1.2.2.2.4", oid));

        assertThatThrownBy(() -> new NotifiedEid("dnie", policies, POLICE, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("dnie");
    }

    @Test
    void schemeWithoutName_isRefused() {
        assertThatThrownBy(() -> new NotifiedEid(" ", POLICIES, POLICE, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void schemeWithoutPolicies_isRefused() {
        List<String> none = List.of();

        assertThatThrownBy(() -> new NotifiedEid("dnie", none, POLICE, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("policies");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {" "})
    void schemeWithoutTspId_isRefused(String tspId) {
        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, tspId, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("tsp-id");
    }

    @ParameterizedTest
    @ValueSource(strings = {"VATES-S2816015H", "NTRES-SANDBOXQTSP", "PSDBE-NBB-1234", "LEIXG-529900T8BM49AURSDO55"})
    void tspIdOfTheStandard_isAccepted(String tspId) {
        assertThat(new NotifiedEid("dnie", POLICIES, tspId, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY).tspId())
                .isEqualTo(tspId);
    }

    @ParameterizedTest
    @ValueSource(strings = {"S2816015H", "VATES", "VATES-", "VATESS2816015H", "VATes-S2816015H", "ABCES-S2816015H",
            "vates-S2816015H", "VATES--S2816015H", "VATES-S2816 015H", "VATES-S28160/15H", "Dirección General de la Policía"})
    void malformedTspId_isRefusedWithTheSchemeAndTheValue(String tspId) {
        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, tspId, AssuranceLevel.SUBSTANTIAL, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("dnie")
                .hasMessageContaining(tspId);
    }

    @Test
    void malformedTspIdInTheConfiguration_stopsTheStartup() {
        runner.withPropertyValues(
                        SCHEME + "name=dnie",
                        SCHEME + "policies[0]=2.16.724.1.2.2.2.4",
                        SCHEME + "tsp-id=AC DNIE 004",
                        SCHEME + "level=substantial",
                        SCHEME + "amr[0]=hwk")
                .run(context -> assertThat(context).hasFailed());
    }

    @Test
    void schemeWithoutLevel_isRefused() {
        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, POLICE, null, HARDWARE_KEY))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("level");
    }

    @Test
    void schemeWithoutAmr_isRefused() {
        List<String> none = List.of();

        assertThatThrownBy(() -> new NotifiedEid("dnie", POLICIES, POLICE, AssuranceLevel.SUBSTANTIAL, none))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("amr");
    }

    @Configuration
    @EnableConfigurationProperties(NotifiedEidProperties.class)
    static class Enabled {
    }
}
