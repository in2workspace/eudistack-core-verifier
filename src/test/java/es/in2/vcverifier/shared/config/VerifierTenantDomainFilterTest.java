package es.in2.vcverifier.shared.config;

import com.eudistack.tenancy.EudistackTenancyProperties;
import com.eudistack.tenancy.web.ActiveTenantRegistry;
import com.eudistack.tenancy.web.TenantContext;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Verifier addition to the SDK tenant filter (EUD-386). The tenant resolution itself (header, host, registry,
 * 400/404/503) is tested in the SDK.
 */
class TenantDomainFilterTest {

    private static final String SECURE_HOST = "secure.127.0.0.1.nip.io";

    private final ActiveTenantRegistry registry = slug -> Set.of("sandbox", "cgcom").contains(slug);
    private final VerifierTenantDomainFilter filter = new VerifierTenantDomainFilter(
            new EudistackTenancyProperties("_verifier", null, null, true, null), registry);

    @Test
    void doFilter_corsPreflightOnTheSecureHost_ReachesTheChainWithoutTenant() throws Exception {
        MockHttpServletRequest request = request(SECURE_HOST, "OPTIONS");
        request.addHeader(HttpHeaders.ORIGIN, "https://sandbox.127.0.0.1.nip.io");
        request.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST");
        AtomicReference<Boolean> reached = new AtomicReference<>(false);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, (req, res) -> reached.set(true));

        assertThat(reached.get()).isTrue();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(VerifierTenantDomainFilter.getCurrentTenant(request)).isNull();
    }

    @Test
    void doFilter_certificatePostWithTenantHeader_BindsTheTenant() throws Exception {
        MockHttpServletRequest request = request(SECURE_HOST, "POST");
        request.addHeader("X-Tenant", "cgcom");
        AtomicReference<String> bound = new AtomicReference<>();

        filter.doFilter(request, new MockHttpServletResponse(),
                (req, res) -> bound.set(TenantContext.current().orElse(null)));

        assertThat(bound.get()).isEqualTo("cgcom");
        assertThat(VerifierTenantDomainFilter.getCurrentTenant(request)).isEqualTo("cgcom");
    }

    @Test
    void doFilter_optionsWithoutPreflightHeaders_IsFiltered() throws Exception {
        MockHttpServletRequest request = request(SECURE_HOST, "OPTIONS");
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<Boolean> reached = new AtomicReference<>(false);

        filter.doFilter(request, response, (req, res) -> reached.set(true));

        assertThat(reached.get()).isFalse();
        assertThat(response.getStatus()).isEqualTo(404);
    }

    @Test
    void getCurrentTenant_NoAttribute_ReturnsNull() {
        assertThat(VerifierTenantDomainFilter.getCurrentTenant(new MockHttpServletRequest())).isNull();
    }

    private static MockHttpServletRequest request(String host, String method) {
        MockHttpServletRequest request = new MockHttpServletRequest(method, "/verifier/api/login/certificate");
        request.setContextPath("/verifier");
        request.setServerName(host);
        return request;
    }
}
