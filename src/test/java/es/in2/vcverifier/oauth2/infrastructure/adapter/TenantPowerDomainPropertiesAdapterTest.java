package es.in2.vcverifier.oauth2.infrastructure.adapter;

import es.in2.vcverifier.shared.config.properties.TenantPowerDomainsProperties;
import org.junit.jupiter.api.Test;
import org.springframework.boot.context.properties.bind.Binder;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.env.SystemEnvironmentPropertySource;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

class TenantPowerDomainPropertiesAdapterTest {

    private static TenantPowerDomainPropertiesAdapter adapterOf(List<String> entries) {
        return new TenantPowerDomainPropertiesAdapter(new TenantPowerDomainsProperties(entries));
    }

    private static TenantPowerDomainPropertiesAdapter adapterBoundFromEnv(String value) {
        StandardEnvironment env = new StandardEnvironment();
        // Boot applies the env-var name mapping only to the source named "systemEnvironment".
        env.getPropertySources().replace(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                new SystemEnvironmentPropertySource(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME,
                        Map.of("VERIFIER_TENANTPOWERDOMAINS", value)));
        return new TenantPowerDomainPropertiesAdapter(
                Binder.get(env).bind("verifier", TenantPowerDomainsProperties.class).get());
    }

    @Test
    void powerDomainOf_mappedTenant_returnsMappedDomain() {
        assertEquals("DOME", adapterOf(List.of("dome-dev2=DOME")).powerDomainOf("dome-dev2"));
    }

    @Test
    void powerDomainOf_unmappedTenant_returnsTenant() {
        assertEquals("kpmg", adapterOf(List.of("dome-dev2=DOME")).powerDomainOf("kpmg"));
    }

    @Test
    void powerDomainOf_nullEntries_returnsTenant() {
        assertEquals("kpmg", adapterOf(null).powerDomainOf("kpmg"));
    }

    @Test
    void powerDomainOf_mappingToEudistack_ignoredAndReturnsTenant() {
        assertEquals("dome-dev2", adapterOf(List.of("dome-dev2=eudistack")).powerDomainOf("dome-dev2"));
    }

    @Test
    void powerDomainOf_tenantCaseInsensitive_returnsMappedDomain() {
        assertEquals("DOME", adapterOf(List.of("Dome-Dev2=DOME")).powerDomainOf("dome-dev2"));
    }

    @Test
    void constructor_malformedEntry_failsFast() {
        assertThrows(IllegalArgumentException.class, () -> adapterOf(List.of("dome-dev2")));
        assertThrows(IllegalArgumentException.class, () -> adapterOf(List.of("dome-dev2=")));
        assertThrows(IllegalArgumentException.class, () -> adapterOf(List.of("=DOME")));
    }

    @Test
    void powerDomainOf_nullTenant_returnsNull() {
        assertNull(adapterOf(List.of()).powerDomainOf(null));
    }

    @Test
    void powerDomainOf_boundFromSystemEnvironmentVariable_resolvesTenantWithDash() {
        assertEquals("DOME", adapterBoundFromEnv("dome-dev2=DOME").powerDomainOf("dome-dev2"));
    }

    @Test
    void powerDomainOf_boundFromSystemEnvironmentVariableCommaSeparated_resolvesEachTenant() {
        TenantPowerDomainPropertiesAdapter adapter = adapterBoundFromEnv("dome-dev2=DOME, other=OTHER");
        assertEquals("DOME", adapter.powerDomainOf("dome-dev2"));
        assertEquals("OTHER", adapter.powerDomainOf("other"));
    }
}
