package es.in2.vcverifier.shared.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PlatformDatabaseUsersCheckTest {

    @Test
    void platformUsers_pass() {
        assertThatCode(() -> new PlatformDatabaseUsersCheck("eudistack_app_user", "eudistack_flyway_user")
                .afterPropertiesSet()).doesNotThrowAnyException();
    }

    @Test
    void masterUserInThePool_stopsTheStartWithoutNamingIt() {
        assertThatThrownBy(() -> new PlatformDatabaseUsersCheck("master_admin", "eudistack_flyway_user")
                .afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.datasource.username must be eudistack_app_user")
                .hasMessageNotContaining("master_admin");
    }

    @Test
    void masterUserInFlyway_stopsTheStart() {
        assertThatThrownBy(() -> new PlatformDatabaseUsersCheck("eudistack_app_user", "master_admin")
                .afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.flyway.user must be eudistack_flyway_user");
    }

    @Test
    void missingUsers_stopTheStart() {
        assertThatThrownBy(() -> new PlatformDatabaseUsersCheck("", "").afterPropertiesSet())
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.datasource.username");
    }
}
