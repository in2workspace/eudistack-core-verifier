package es.in2.vcverifier.shared.config.properties;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

/**
 * {@code verifier.tenant-power-domains}: entries {@code <tenant>=<DOMAIN>}, the power domain
 * that the machine credentials of each tenant carry. Env: {@code VERIFIER_TENANTPOWERDOMAINS}, comma separated.
 */
@ConfigurationProperties(prefix = "verifier")
public record TenantPowerDomainsProperties(List<String> tenantPowerDomains) {

    public TenantPowerDomainsProperties {
        tenantPowerDomains = tenantPowerDomains == null ? List.of() : List.copyOf(tenantPowerDomains);
    }
}
