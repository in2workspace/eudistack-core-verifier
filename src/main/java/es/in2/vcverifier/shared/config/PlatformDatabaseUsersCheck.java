package es.in2.vcverifier.shared.config;

import com.eudistack.tenancy.TenantSessionSql;
import org.springframework.beans.factory.InitializingBean;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Stops the start when the database users are not the platform ones (EUD-386, rolling cutover).
 *
 * <p>The image that talks to the SDK can reach a task definition of the old revision: the CD of DEV publishes
 * {@code latest} and forces a new deployment on whatever task definition the service has. That one connects the
 * pool and Flyway with the RDS master user. The SDK migrator would then migrate every {@code <slug>_verifier} as the
 * master, V10 included, before the task definition of the cutover, and every request would fail at
 * {@code SET LOCAL ROLE}. This check runs while the context is created, before the migrator and before any
 * scheduled job, so such a task stops without touching the database and the old tasks keep serving.
 */
@Component
public class PlatformDatabaseUsersCheck implements InitializingBean {

    private final String poolUser;
    private final String flywayUser;

    public PlatformDatabaseUsersCheck(@Value("${spring.datasource.username:}") String poolUser,
                                      @Value("${spring.flyway.user:}") String flywayUser) {
        this.poolUser = poolUser;
        this.flywayUser = flywayUser;
    }

    @Override
    public void afterPropertiesSet() {
        require("spring.datasource.username", poolUser, TenantSessionSql.POOL_USER);
        require("spring.flyway.user", flywayUser, TenantSessionSql.FLYWAY_USER);
    }

    private static void require(String property, String actual, String expected) {
        if (!expected.equals(actual)) {
            // The actual value is not logged: it may be the master user of the instance.
            throw new IllegalStateException(property + " must be " + expected
                    + ": the task definition is not the one of the tenancy by role (EUD-386)");
        }
    }
}
