package es.in2.vcverifier.shared.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PlatformDatabaseUsersCheckTest {

    @Test
    void platformUsers_pass() {
        PlatformDatabaseUsersCheck check = new PlatformDatabaseUsersCheck("eudistack_app_user", "eudistack_flyway_user");

        assertThatCode(check::afterPropertiesSet).doesNotThrowAnyException();
    }

    @Test
    void masterUserInThePool_stopsTheStartWithoutNamingIt() {
        PlatformDatabaseUsersCheck check = new PlatformDatabaseUsersCheck("master_admin", "eudistack_flyway_user");

        assertThatThrownBy(check::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.datasource.username must be eudistack_app_user")
                .hasMessageNotContaining("master_admin");
    }

    @Test
    void masterUserInFlyway_stopsTheStart() {
        PlatformDatabaseUsersCheck check = new PlatformDatabaseUsersCheck("eudistack_app_user", "master_admin");

        assertThatThrownBy(check::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.flyway.user must be eudistack_flyway_user");
    }

    @Test
    void missingUsers_stopTheStart() {
        PlatformDatabaseUsersCheck check = new PlatformDatabaseUsersCheck("", "");

        assertThatThrownBy(check::afterPropertiesSet)
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("spring.datasource.username");
    }
}
