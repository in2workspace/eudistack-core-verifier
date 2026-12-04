package es.in2.vcverifier.oauth2.domain.port;

public interface TenantPowerDomainPort {

    /**
     * Power domain that authorizes a tenant for machines that are not pre-registered.
     * Returns the tenant itself when none is configured for it.
     */
    String powerDomainOf(String tenant);
}
