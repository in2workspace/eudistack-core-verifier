package es.in2.vcverifier.support;

import com.eudistack.tenancy.web.TenantContext;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Test only: the MockMvc tests that run without the filter chain ({@code addFilters = false}) set the tenant as the
 * request attribute {@code tenantDomain}; this binds it in {@link TenantContext} for the request, as the SDK tenant
 * filter does (EUD-386). Requests with a bound tenant, or without the attribute, pass untouched.
 */
public class TenantAttributeBindingFilter extends OncePerRequestFilter {

    private static final String TENANT_ATTRIBUTE = com.eudistack.tenancy.web.TenantDomainFilter.TENANT_ATTRIBUTE;

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        Object tenant = request.getAttribute(TENANT_ATTRIBUTE);
        if (TenantContext.current().isPresent() || !(tenant instanceof String slug)) {
            chain.doFilter(request, response);
            return;
        }
        try {
            ScopedValue.where(TenantContext.CURRENT, slug).call(() -> {
                chain.doFilter(request, response);
                return null;
            });
        } catch (ServletException | IOException | RuntimeException e) {
            throw e;
        } catch (Exception e) {
            throw new ServletException(e);
        }
    }
}
