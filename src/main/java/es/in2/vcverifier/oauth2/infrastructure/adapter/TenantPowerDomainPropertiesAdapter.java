package es.in2.vcverifier.oauth2.infrastructure.adapter;

import es.in2.vcverifier.oauth2.domain.port.TenantPowerDomainPort;
import es.in2.vcverifier.shared.config.properties.TenantPowerDomainsProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

@Slf4j
@Component
public class TenantPowerDomainPropertiesAdapter implements TenantPowerDomainPort {

    private static final String PLATFORM_DOMAIN = "EUDISTACK";

    private final Map<String, String> powerDomainByTenant = new HashMap<>();

    public TenantPowerDomainPropertiesAdapter(TenantPowerDomainsProperties properties) {
        for (String entry : properties.tenantPowerDomains()) {
            if (entry == null || entry.isBlank()) {
                continue;
            }
            int separator = entry.indexOf('=');
            String tenant = separator < 0 ? "" : entry.substring(0, separator).trim();
            String powerDomain = separator < 0 ? "" : entry.substring(separator + 1).trim();
            if (tenant.isEmpty() || powerDomain.isEmpty()) {
                throw new IllegalArgumentException(
                        "Invalid verifier.tenant-power-domains entry '" + entry + "': expected <tenant>=<DOMAIN>");
            }
            if (PLATFORM_DOMAIN.equalsIgnoreCase(powerDomain)) {
                log.warn("Ignoring verifier.tenant-power-domains mapping of tenant '{}' to {}: "
                        + "the request tenant is used instead", tenant, PLATFORM_DOMAIN);
                continue;
            }
            powerDomainByTenant.put(normalize(tenant), powerDomain);
        }
    }

    @Override
    public String powerDomainOf(String tenant) {
        if (tenant == null) {
            return null;
        }
        return powerDomainByTenant.getOrDefault(normalize(tenant), tenant);
    }

    private static String normalize(String tenant) {
        return tenant.trim().toLowerCase(Locale.ROOT);
    }
}
