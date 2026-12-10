package es.in2.vcverifier.support;

import org.springframework.boot.test.autoconfigure.web.servlet.MockMvcBuilderCustomizer;
import org.springframework.context.ConfigurableApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.test.context.ContextConfigurationAttributes;
import org.springframework.test.context.ContextCustomizer;
import org.springframework.test.context.ContextCustomizerFactory;
import org.springframework.test.context.MergedContextConfiguration;

import java.util.List;
import java.util.Map;

/**
 * Every Spring test context of the Verifier runs on {@link TenancyTestDatabase} (EUD-386): the SDK migrator needs a
 * reachable PostgreSQL with the platform roles at start, also in the tests that never read a session. MockMvc gets
 * {@link TenantAttributeBindingFilter} for the tests that run without the filter chain. Registered in
 * {@code META-INF/spring.factories}.
 */
public class TenancyTestDatabaseContextCustomizerFactory implements ContextCustomizerFactory {

    @Override
    public ContextCustomizer createContextCustomizer(Class<?> testClass,
                                                     List<ContextConfigurationAttributes> configAttributes) {
        return new Customizer();
    }

    private static final class Customizer implements ContextCustomizer {

        @Override
        public void customizeContext(ConfigurableApplicationContext context, MergedContextConfiguration config) {
            context.getEnvironment().getPropertySources().addFirst(
                    new MapPropertySource("tenancyTestDatabase", Map.copyOf(TenancyTestDatabase.properties())));
            // One shared database lets classes share a cached context, and with it the per-IP buckets of
            // RateLimitFilter (all MockMvc requests come from 127.0.0.1). Off by default, lowest precedence: a
            // test that sets the limits keeps them. RateLimitFilterTest covers the limiter itself.
            context.getEnvironment().getPropertySources().addLast(new MapPropertySource("testRateLimitDefaults",
                    Map.of("verifier.rate-limit.auth-per-minute", "0", "verifier.rate-limit.general-per-minute", "0")));
            // MockMvc without the filter chain still binds the tenant the test sets as request attribute.
            MockMvcBuilderCustomizer bindTenant = builder -> builder.addFilters(new TenantAttributeBindingFilter());
            context.getBeanFactory().registerSingleton("tenantAttributeBindingMockMvcCustomizer", bindTenant);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Customizer;
        }

        @Override
        public int hashCode() {
            return Customizer.class.hashCode();
        }
    }
}
