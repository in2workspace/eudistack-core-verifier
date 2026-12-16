package es.in2.vcverifier.shared.config;

import com.eudistack.tenancy.EudistackTenancyProperties;
import com.eudistack.tenancy.web.ActiveTenantRegistry;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.cors.CorsUtils;

/**
 * The tenant filter of the platform SDK (EUD-386), with one addition for the Verifier: a CORS preflight is not
 * filtered.
 *
 * <p>The SDK filter resolves the tenant from {@code X-Tenant} or from the first label of the host, checks that it is
 * active in {@code public.tenant_registry}, and binds it to the request: in {@code TenantContext}, in the MDC, in the
 * server observation and in the request attribute {@link #TENANT_ATTRIBUTE} ({@code tenantDomain}). It answers 400
 * without a tenant, 404 for a tenant that is not active and 503 if the registry cannot be read.
 *
 * <p>The certificate login posts to the {@code secure.*} host, whose first label is not a tenant: the login page
 * sends the tenant in {@code X-Tenant}, but the browser preflight before that POST carries no header values, and
 * {@code PublicCorsConfig} answers it for every login origin without a tenant. The SDK filter would answer it 404
 * before CORS runs. A preflight never reaches a controller nor the database: Spring's CORS filter answers it.
 */
public class VerifierTenantDomainFilter extends com.eudistack.tenancy.web.TenantDomainFilter {

    public VerifierTenantDomainFilter(EudistackTenancyProperties tenancy, ActiveTenantRegistry registry) {
        super(tenancy, registry);
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return CorsUtils.isPreFlightRequest(request) || super.shouldNotFilter(request);
    }

    /**
     * The tenant the filter resolved for this request, or {@code null} on a path outside the filter.
     */
    public static String getCurrentTenant(HttpServletRequest request) {
        Object tenant = request.getAttribute(TENANT_ATTRIBUTE);
        return tenant instanceof String s ? s : null;
    }
}
