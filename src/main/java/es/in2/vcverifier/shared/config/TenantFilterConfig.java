package es.in2.vcverifier.shared.config;

import com.eudistack.tenancy.EudistackTenancyProperties;
import com.eudistack.tenancy.web.ActiveTenantRegistry;
import com.eudistack.tenancy.web.autoconfigure.WebTenancyAutoConfiguration;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Registers the Verifier's {@link TenantDomainFilter} in place of the SDK one (EUD-386): the SDK registers its own
 * only when no {@code TenantDomainFilter} bean exists. Same order as the SDK, before Spring Security.
 */
@Configuration
public class TenantFilterConfig {

    @Bean
    public TenantDomainFilter tenantDomainFilter(EudistackTenancyProperties tenancy, ActiveTenantRegistry registry) {
        return new TenantDomainFilter(tenancy, registry);
    }

    @Bean
    public FilterRegistrationBean<TenantDomainFilter> tenantDomainFilterRegistration(TenantDomainFilter filter) {
        FilterRegistrationBean<TenantDomainFilter> registration = new FilterRegistrationBean<>(filter);
        registration.setOrder(WebTenancyAutoConfiguration.FILTER_ORDER);
        return registration;
    }
}
