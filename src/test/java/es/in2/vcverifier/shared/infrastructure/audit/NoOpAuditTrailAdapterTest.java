package es.in2.vcverifier.shared.infrastructure.audit;

import es.in2.vcverifier.shared.domain.model.audit.AuditEntry;
import es.in2.vcverifier.shared.domain.model.audit.SystemActor;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/** The no-op audit trail and the two signals of DT-002 AD-12: the WARN when it is created and auditoria.required. */
class NoOpAuditTrailAdapterTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withUserConfiguration(NoOpAuditTrailAdapter.class);

    @Test
    void auditNotRequired_theNoOpStartsAndRunsTheActionsUntouched() {
        contextRunner.run(context -> {
            assertThat(context).hasNotFailed().hasSingleBean(NoOpAuditTrailAdapter.class);
            NoOpAuditTrailAdapter adapter = context.getBean(NoOpAuditTrailAdapter.class);
            adapter.stage(mock(AuditEntry.class));
            adapter.stageInNewTransaction(mock(AuditEntry.class));
            assertThat(adapter.asSystem("sandbox", "verifier", () -> "result")).isEqualTo("result");
            assertThat(adapter.withCorrelationId("login-1", () -> "result")).isEqualTo("result");
        });
    }

    @Test
    void auditRequired_theNoOpStopsTheStartUp() {
        // AUDIT_REQUIRED=true on an image without audit, or with the publisher off
        contextRunner.withPropertyValues("auditoria.required=true")
                .run(context -> assertThat(context).hasFailed()
                        .getFailure()
                        .rootCause()
                        .isInstanceOf(IllegalStateException.class)
                        .hasMessageContaining("auditoria.required is true")
                        .hasMessageContaining("no-op"));
    }

    @Test
    void auditRequired_constructedDirectly_throws() {
        assertThatThrownBy(() -> new NoOpAuditTrailAdapter(true))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("AUDIT_REQUIRED");
    }

    @Test
    void publisherEnabled_theNoOpIsNotCreated() {
        contextRunner.withPropertyValues("auditoria.publisher.enabled=true", "auditoria.required=true")
                .run(context -> assertThat(context).hasNotFailed().doesNotHaveBean(NoOpAuditTrailAdapter.class));
    }

    @Test
    void asSystem_fullActor_runsTheActionAndReturnsItsResult() {
        NoOpAuditTrailAdapter adapter = new NoOpAuditTrailAdapter(false);

        String result = adapter.asSystem("dome", new SystemActor("machine-1", null, null, null), () -> "result");

        assertThat(result).isEqualTo("result");
    }
}
