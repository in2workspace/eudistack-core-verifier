package es.in2.vcverifier.shared.infrastructure.audit;

import es.in2.vcverifier.shared.domain.model.audit.SystemActor;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

class NoOpAuditTrailAdapterTest {

    @Test
    void asSystem_fullActor_runsTheActionAndReturnsItsResult() {
        NoOpAuditTrailAdapter adapter = new NoOpAuditTrailAdapter();

        String result = adapter.asSystem("dome", new SystemActor("machine-1", null, null, null), () -> "result");

        assertEquals("result", result);
    }
}
