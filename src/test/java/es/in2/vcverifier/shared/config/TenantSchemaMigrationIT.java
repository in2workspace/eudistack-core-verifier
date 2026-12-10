package es.in2.vcverifier.shared.config;

import com.eudistack.tenancy.TenantSchemaFlywayMigrator;
import es.in2.vcverifier.support.TenancyTestDatabase;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.api.Test;
import org.springframework.boot.DefaultApplicationArguments;
import org.springframework.boot.autoconfigure.flyway.FlywayProperties;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;
import java.util.UUID;

import static es.in2.vcverifier.support.TenancyTestDatabase.APP_PASSWORD;
import static es.in2.vcverifier.support.TenancyTestDatabase.APP_USER;
import static es.in2.vcverifier.support.TenancyTestDatabase.FLYWAY_PASSWORD;
import static es.in2.vcverifier.support.TenancyTestDatabase.FLYWAY_USER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/**
 * The start of the Verifier on its own migrations (EUD-386): the SDK migrator with the {@code db/tenant} scripts and
 * the Flyway settings of {@code application.yaml}. Each case gets its own database of the shared server, with its own
 * {@code public.tenant_registry}, so that a tenant without history or without role never reaches the registry the
 * other integration tests start on. The tenant roles are of the server, so their names are unique to this class.
 */
class TenantSchemaMigrationIT {

    @Test
    void start_schemaFilledBySplitWithoutHistory_baselinesRunsV2ToV10AndKeepsTheRows() throws Exception {
        // Arrange: EC-01, a <slug>_verifier as the EUD-385 split leaves it, the V9 tables with their tenant column
        // and rows, and no Flyway history.
        String database = database();
        String slug = "ec01-split";
        String schema = slug + "_verifier";
        tenant(database, slug, true);
        Flyway.configure()
                .dataSource(TenancyTestDatabase.jdbcUrl(database), FLYWAY_USER, FLYWAY_PASSWORD)
                .schemas(schema)
                .createSchemas(true)
                .locations("classpath:db/tenant")
                .target("9")
                .load()
                .migrate();
        JdbcTemplate flyway = flywayUser(database);
        String q = '"' + schema + "\".";
        flyway.execute("DROP TABLE " + q + "flyway_schema_history");
        flyway.update("""
                INSERT INTO %ssso_session (id, tenant, holder_hash, established_at, expires_at, state, last_used_at)
                VALUES ('s-1', ?, 'h-1', now(), now() + interval '1 hour', 'ACTIVE', now())""".formatted(q), slug);
        flyway.update("""
                INSERT INTO %ssso_session_client (session_id, tenant, client_id, first_seen_at, last_used_at)
                VALUES ('s-1', ?, 'portal', now(), now())""".formatted(q), slug);
        flyway.update("""
                INSERT INTO %ssso_audit_event (id, tenant, event_type, holder_hash, occurred_at)
                VALUES (?, ?, 'SSO_SESSION_ESTABLISHED', 'h-1', now())""".formatted(q), UUID.randomUUID(), slug);

        // Act
        migrator(database).run(new DefaultApplicationArguments());

        // Assert
        JdbcTemplate admin = superuser(database);
        assertThat(admin.queryForList("""
                SELECT table_name FROM information_schema.columns
                WHERE table_schema = ? AND column_name = 'tenant'""", String.class, schema)).isEmpty();
        assertThat(admin.queryForList("""
                SELECT version FROM "%s".flyway_schema_history WHERE success ORDER BY installed_rank"""
                .formatted(schema), String.class))
                .containsExactly("1", "2", "3", "4", "5", "6", "7", "8", "9", "10");
        assertThat(admin.queryForObject("""
                SELECT indexdef FROM pg_indexes WHERE schemaname = ? AND indexname = 'uq_sso_session_holder_active'""",
                String.class, schema)).contains("UNIQUE").contains("(holder_hash)").contains("'ACTIVE'");
        assertThat(admin.queryForObject("""
                SELECT count(*) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid
                WHERE t.tgname = 'trg_sso_audit_prevent_mods' AND c.relnamespace = ?::regnamespace""",
                Integer.class, '"' + schema + '"')).isEqualTo(1);
        // The pool user reaches the rows only through the tenant role, as a request of the tenant does.
        assertThat(asTenant(database, slug, schema, "SELECT holder_hash FROM sso_session")).containsExactly("h-1");
        assertThat(asTenant(database, slug, schema, "SELECT client_id FROM sso_session_client"))
                .containsExactly("portal");
        assertThat(asTenant(database, slug, schema, "SELECT holder_hash FROM sso_audit_event"))
                .containsExactly("h-1");
    }

    @Test
    void start_activeTenantWithoutRole_failsNamingTheRole() {
        // Arrange: ES-01, the onboarding did not create the role
        String database = database();
        superuser(database).update(
                "INSERT INTO public.tenant_registry (schema_name, status) VALUES ('es01-norole', 'active')");
        TenantSchemaFlywayMigrator migrator = migrator(database);

        // Act & Assert
        assertThatIllegalStateException()
                .isThrownBy(() -> migrator.run(new DefaultApplicationArguments()))
                .withMessageContaining("role_tenant_es01-norole");
    }

    @Test
    void start_poolUserNotMemberOfTheRole_failsNamingTheRole() {
        // Arrange: ES-01, the role exists but eudistack_app_user is not a member
        String database = database();
        tenant(database, "es01-nomember", false);
        TenantSchemaFlywayMigrator migrator = migrator(database);

        // Act & Assert
        assertThatIllegalStateException()
                .isThrownBy(() -> migrator.run(new DefaultApplicationArguments()))
                .withMessageContaining("role_tenant_es01-nomember");
    }

    /** A new database with the platform layout of {@link TenancyTestDatabase}, empty registry. */
    private static String database() {
        String database = "mig_" + UUID.randomUUID().toString().replace("-", "");
        TenancyTestDatabase.superuser("postgres", "CREATE DATABASE " + database);
        TenancyTestDatabase.superuser(database, """
                GRANT CREATE ON DATABASE %s TO eudistack_flyway_user;
                REVOKE ALL ON SCHEMA public FROM PUBLIC;
                GRANT USAGE ON SCHEMA public TO eudistack_app_user, eudistack_flyway_user;
                CREATE TABLE public.tenant_registry (schema_name TEXT PRIMARY KEY, status TEXT NOT NULL);
                GRANT SELECT ON public.tenant_registry TO eudistack_app_user, eudistack_flyway_user;
                """.formatted(database));
        return database;
    }

    /** As the onboarding does: the role, its membership if asked, and the tenant active in the registry. */
    private static void tenant(String database, String slug, boolean member) {
        TenancyTestDatabase.superuser(database, """
                CREATE ROLE "role_tenant_%1$s" NOLOGIN;
                GRANT USAGE ON SCHEMA public TO "role_tenant_%1$s";
                %2$s
                INSERT INTO public.tenant_registry (schema_name, status) VALUES ('%1$s', 'active');
                """.formatted(slug, member ? "GRANT \"role_tenant_" + slug + "\" TO eudistack_app_user;" : ""));
    }

    /** The SDK migrator with the Flyway settings of application.yaml. */
    private static TenantSchemaFlywayMigrator migrator(String database) {
        FlywayProperties flyway = new FlywayProperties();
        flyway.setUrl(TenancyTestDatabase.jdbcUrl(database));
        flyway.setUser(FLYWAY_USER);
        flyway.setPassword(FLYWAY_PASSWORD);
        flyway.setLocations(List.of("classpath:db/tenant"));
        flyway.setBaselineOnMigrate(true);
        flyway.setValidateMigrationNaming(true);
        return new TenantSchemaFlywayMigrator(flyway, TenancyTestDatabase.TENANCY);
    }

    private static JdbcTemplate flywayUser(String database) {
        return new JdbcTemplate(
                new DriverManagerDataSource(TenancyTestDatabase.jdbcUrl(database), FLYWAY_USER, FLYWAY_PASSWORD));
    }

    private static JdbcTemplate superuser(String database) {
        return TenancyTestDatabase.superuserJdbc(database);
    }

    private static List<String> asTenant(String database, String slug, String schema, String sql) {
        DriverManagerDataSource dataSource =
                new DriverManagerDataSource(TenancyTestDatabase.jdbcUrl(database), APP_USER, APP_PASSWORD);
        JdbcTemplate jdbc = new JdbcTemplate(dataSource);
        return new TransactionTemplate(new DataSourceTransactionManager(dataSource)).execute(status -> {
            jdbc.execute("SET LOCAL ROLE \"role_tenant_" + slug + "\"");
            jdbc.execute("SET LOCAL search_path TO \"" + schema + "\"");
            return jdbc.queryForList(sql, String.class);
        });
    }
}
