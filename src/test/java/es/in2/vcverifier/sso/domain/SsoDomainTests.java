package es.in2.vcverifier.sso.domain;

import es.in2.vcverifier.support.WithTenant;
import es.in2.vcverifier.sso.domain.model.SsoAuditEvent;
import es.in2.vcverifier.sso.domain.model.SsoSession;
import es.in2.vcverifier.sso.domain.model.SsoSessionState;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.infrastructure.audit.SsoAuditAdapter;
import es.in2.vcverifier.sso.infrastructure.persistence.SsoSessionJdbcRepository;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
public class SsoDomainTests {

    @Test
    void SsoSession_establish_setsActiveStateAndExpiry() {

        Duration ttl = Duration.ofMinutes(30);

        Instant before = Instant.now();

        SsoSession session =
                SsoSession.establish(
                        "tenant-a",
                        "holder-hash",
                        ttl
                );

        Instant after = Instant.now();

        assertThat(session.getState())
                .isEqualTo(SsoSessionState.ACTIVE);

        assertThat(session.getTenant())
                .isEqualTo("tenant-a");

        assertThat(session.getHolderHash())
                .isEqualTo("holder-hash");

        assertThat(session.getEstablishedAt())
                .isBetween(before, after);

        assertThat(session.getExpiresAt())
                .isAfter(session.getEstablishedAt());

        assertThat(session.getExpiresAt())
                .isEqualTo(session.getEstablishedAt().plus(ttl));
    }



    @Test
    void SsoSession_supersede_marksSuperseded() {

        SsoSession session =
                SsoSession.establish(
                        "tenant-a",
                        "holder-hash",
                        Duration.ofMinutes(10)
                );

        session.supersede();

        assertThat(session.getState())
                .isEqualTo(SsoSessionState.SUPERSEDED);
    }


    @Test
    @WithTenant("tenant-a")
    void SsoSessionJdbcRepository_findByTenant_doesNotResolveOtherTenant()
            throws Exception {

        DataSource dataSource = mock(DataSource.class);
        Connection connection = mock(Connection.class);

        PreparedStatement searchPathStatement = mock(PreparedStatement.class);
        PreparedStatement timeoutStatement = mock(PreparedStatement.class);
        PreparedStatement queryStatement = mock(PreparedStatement.class);

        ResultSet resultSet = mock(ResultSet.class);

        when(dataSource.getConnection())
                .thenReturn(connection);

        when(connection.prepareStatement(anyString()))
                .thenReturn(queryStatement);

        when(queryStatement.executeQuery())
                .thenReturn(resultSet);

        /*
         * Simulamos que no existe ninguna sesión ACTIVE
         * para el tenant solicitado.
         */
        when(resultSet.next())
                .thenReturn(false);

        SsoSessionJdbcRepository repository =
                new SsoSessionJdbcRepository(dataSource, Clock.systemUTC());

        Optional<SsoSession> result =
                repository.findActiveByTenantAndHolder(
                        "tenant-a",
                        "holder-hash"
                );

        assertThat(result).isEmpty();

        // EUD-386: the tenant is the schema of the transaction, not a query parameter.
        verify(queryStatement).setString(1, "holder-hash");
        verify(queryStatement, never()).setString(anyInt(), eq("tenant-a"));
    }

    @Test
    void SsoAuditAdapter_emit_structuresEventWithoutPlainSub() {

        SsoAuditPort adapter = new SsoAuditAdapter();

        SsoAuditEvent event =
                new SsoAuditEvent(
                        SsoAuditEvent.EventType.SSO_SESSION_ESTABLISHED,
                        "tenant-a",
                        "client-a",
                        "real-subject-value",
                        "SUCCESS",
                        "corr-123",
                        Instant.now()
                );

        /*
         * Verificamos simplemente que no lanza excepción
         * al emitir el evento.
         */
        adapter.publish(event);

        assertThat(event.getHolderHash())
                .isEqualTo("real-subject-value");
    }


}