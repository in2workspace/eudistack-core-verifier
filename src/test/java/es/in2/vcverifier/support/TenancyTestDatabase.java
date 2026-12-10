package es.in2.vcverifier.support;

import com.eudistack.tenancy.EudistackTenancyProperties;
import com.eudistack.tenancy.TenantSchemaFlywayMigrator;
import com.eudistack.tenancy.web.TenantAwareDataSource;
import com.eudistack.tenancy.web.TenantContext;
import org.springframework.boot.autoconfigure.flyway.FlywayProperties;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import org.testcontainers.containers.PostgreSQLContainer;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

/**
 * One PostgreSQL for the integration tests, with the isolation model of the platform (EUD-380, EUD-386), as the
 * SDK fixture {@code TenancyPostgres} builds it:
 * <ul>
 *   <li>{@code eudistack_flyway_user}, the DDL user the SDK migrator connects with, owner of the tenant schemas;</li>
 *   <li>{@code eudistack_app_user} ({@code LOGIN NOINHERIT}), the pool user, which only reads business tables after
 *       {@code SET LOCAL ROLE "role_tenant_<slug>"};</li>
 *   <li>{@code public.tenant_registry} with every tenant the tests use, active;</li>
 *   <li>in the full build only, {@code public.audit_outbox} of the audit starter, writable by the tenant roles (the
 *       staging runs in the tenant transaction) and by the pool user (the dispatcher). Its script comes in the
 *       starter jar, which the public build does not have (DT-002 AD-12).</li>
 * </ul>
 * The SDK migrator creates and migrates {@code <slug>_verifier} for each of them here, once, and again (a no-op)
 * when a Spring context starts.
 *
 * <p>The tests read and arrange rows with {@link #admin(String)}, a superuser connection on the schema of one tenant:
 * the application {@code JdbcTemplate} cannot reach business tables outside a tenant transaction.
 */
public final class TenancyTestDatabase {

    public static final String APP_USER = "eudistack_app_user";
    public static final String APP_PASSWORD = "app-secret";
    public static final String FLYWAY_USER = "eudistack_flyway_user";
    public static final String FLYWAY_PASSWORD = "flyway-secret";

    /** Every tenant slug the integration tests use. */
    public static final List<String> TENANTS = List.of(
            "tenant-a", "tenant-b", "tenant-1", "tenant-2", "tenant-legacy", "legacy-tenant", "tenant-sso",
            "sandbox", "cgcom", "dome", "altia", "kpmg");

    /** The tenancy of the Verifier: {@code <slug>_verifier}. */
    public static final EudistackTenancyProperties TENANCY =
            new EudistackTenancyProperties("_verifier", null, null, true, null);

    /** One server for every cached Spring context of the run: room for their pools. */
    private static final PostgreSQLContainer<?> CONTAINER = new PostgreSQLContainer<>("postgres:16-alpine")
            .withCommand("postgres", "-c", "max_connections=400");
    private static final Map<String, JdbcTemplate> ADMIN = new ConcurrentHashMap<>();
    private static final ClassPathResource AUDIT_OUTBOX_SCRIPT =
            new ClassPathResource("db/audit-outbox/V1__public_audit_outbox.sql");

    static {
        CONTAINER.start();
        superuser("""
                CREATE ROLE eudistack_flyway_user LOGIN PASSWORD '%2$s';
                CREATE ROLE eudistack_app_user LOGIN NOINHERIT PASSWORD '%3$s';
                GRANT CREATE ON DATABASE "%1$s" TO eudistack_flyway_user;
                REVOKE ALL ON SCHEMA public FROM PUBLIC;
                GRANT USAGE ON SCHEMA public TO eudistack_app_user, eudistack_flyway_user;
                CREATE TABLE public.tenant_registry (schema_name TEXT PRIMARY KEY, status TEXT NOT NULL);
                GRANT SELECT ON public.tenant_registry TO eudistack_app_user, eudistack_flyway_user;
                """.formatted(CONTAINER.getDatabaseName(), FLYWAY_PASSWORD, APP_PASSWORD));
        if (AUDIT_OUTBOX_SCRIPT.exists()) {
            try (Connection connection = superuserConnection()) {
                ScriptUtils.executeSqlScript(connection, AUDIT_OUTBOX_SCRIPT);
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
            superuser("""
                    ALTER TABLE public.audit_outbox OWNER TO eudistack_flyway_user;
                    GRANT SELECT, INSERT, UPDATE, DELETE ON public.audit_outbox TO eudistack_app_user;
                    """);
        }
        TENANTS.forEach(TenancyTestDatabase::tenant);
        migrate();
    }

    private TenancyTestDatabase() {
    }

    /**
     * The datasource on the pool user and the SDK migrator on the Flyway user. Every Spring test context gets them
     * ({@link TenancyTestDatabaseContextCustomizerFactory}); Boot's own Flyway stays off as in the application.
     */
    public static Map<String, Object> properties() {
        return Map.of(
                "spring.datasource.url", CONTAINER.getJdbcUrl(),
                "spring.datasource.username", APP_USER,
                "spring.datasource.password", APP_PASSWORD,
                "spring.flyway.enabled", "false",
                // Many contexts stay cached during a run, each with its own pool on the same server.
                "spring.datasource.hikari.maximum-pool-size", "4",
                "spring.datasource.hikari.minimum-idle", "0",
                "spring.flyway.url", CONTAINER.getJdbcUrl(),
                "spring.flyway.user", FLYWAY_USER,
                "spring.flyway.password", FLYWAY_PASSWORD);
    }

    /**
     * The pool of the application outside Spring: the pool user behind the SDK {@link TenantAwareDataSource}, for
     * the tests that build the repository by hand.
     */
    public static DataSource dataSource() {
        return new TenantAwareDataSource(
                new DriverManagerDataSource(CONTAINER.getJdbcUrl(), APP_USER, APP_PASSWORD), TENANCY);
    }

    /** {@code <slug>_verifier}. */
    public static String schema(String tenant) {
        return tenant + "_verifier";
    }

    /** A superuser {@code JdbcTemplate} whose unqualified tables are those of {@code <tenant>_verifier}. */
    public static JdbcTemplate admin(String tenant) {
        return ADMIN.computeIfAbsent(tenant, t -> {
            try {
                Connection connection = superuserConnection();
                try (Statement statement = connection.createStatement()) {
                    statement.execute("SET search_path TO \"" + schema(t) + "\", public");
                }
                return new JdbcTemplate(new SingleConnectionDataSource(connection, true));
            } catch (SQLException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    /** Runs the action with the tenant bound, as the tenant filter does for a request. */
    public static void inTenant(String tenant, ThrowingRunnable action) {
        inTenant(tenant, () -> {
            action.run();
            return null;
        });
    }

    /** Runs the action with the tenant bound, as the tenant filter does for a request, and returns its result. */
    public static <T> T inTenant(String tenant, ThrowingSupplier<T> action) {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        TenantContext.runWithTenant(tenant, () -> {
            try {
                result.set(action.get());
            } catch (Exception e) {
                failure.set(e);
            }
        });
        if (failure.get() instanceof RuntimeException runtime) {
            throw runtime;
        }
        if (failure.get() != null) {
            throw new IllegalStateException(failure.get());
        }
        return result.get();
    }

    @FunctionalInterface
    public interface ThrowingRunnable {
        void run() throws Exception;
    }

    @FunctionalInterface
    public interface ThrowingSupplier<T> {
        T get() throws Exception;
    }

    /** As the onboarding does: an active tenant and its role, granted to the pool user, with USAGE on public. */
    private static void tenant(String slug) {
        String role = "role_tenant_" + slug;
        superuser("""
                CREATE ROLE "%1$s" NOLOGIN;
                GRANT USAGE ON SCHEMA public TO "%1$s";
                GRANT "%1$s" TO eudistack_app_user;
                INSERT INTO public.tenant_registry (schema_name, status) VALUES ('%2$s', 'active');
                """.formatted(role, slug));
        if (AUDIT_OUTBOX_SCRIPT.exists()) {
            superuser("GRANT INSERT ON public.audit_outbox TO \"" + role + "\"");
        }
    }

    /** What the Verifier does at start: db/tenant into every {@code <slug>_verifier}, then the tenant grants. */
    public static void migrate() {
        FlywayProperties flyway = new FlywayProperties();
        flyway.setUrl(CONTAINER.getJdbcUrl());
        flyway.setUser(FLYWAY_USER);
        flyway.setPassword(FLYWAY_PASSWORD);
        flyway.setLocations(List.of("classpath:db/tenant"));
        flyway.setBaselineOnMigrate(true);
        try {
            new TenantSchemaFlywayMigrator(flyway, TENANCY).run(null);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The JDBC URL of another database of the same server, for a test that needs its own tenant registry. */
    public static String jdbcUrl(String database) {
        String url = CONTAINER.getJdbcUrl();
        int query = url.indexOf('?');
        String base = query < 0 ? url : url.substring(0, query);
        return base.substring(0, base.lastIndexOf('/') + 1) + database + (query < 0 ? "" : url.substring(query));
    }

    /** A superuser {@code JdbcTemplate} on another database of the same server. */
    public static JdbcTemplate superuserJdbc(String database) {
        return new JdbcTemplate(new DriverManagerDataSource(
                jdbcUrl(database), CONTAINER.getUsername(), CONTAINER.getPassword()));
    }

    /** Runs SQL as superuser on another database of the same server. */
    public static void superuser(String database, String sql) {
        try (Connection connection = DriverManager.getConnection(
                jdbcUrl(database), CONTAINER.getUsername(), CONTAINER.getPassword());
             Statement statement = connection.createStatement()) {
            statement.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Connection superuserConnection() throws SQLException {
        return DriverManager.getConnection(CONTAINER.getJdbcUrl(), CONTAINER.getUsername(), CONTAINER.getPassword());
    }

    private static void superuser(String sql) {
        try (Connection connection = superuserConnection(); Statement statement = connection.createStatement()) {
            statement.execute(sql);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
