package es.in2.vcverifier.shared.infrastructure.audit;

import com.eudistack.auditoria.application.AuditPublisher;
import com.eudistack.auditoria.context.AuditContexts;
import com.eudistack.auditoria.domain.ActorKind;
import com.eudistack.auditoria.domain.AuditActor;
import com.eudistack.auditoria.domain.AuditContext;
import com.eudistack.auditoria.domain.AuditDraft;
import com.eudistack.auditoria.domain.AuditFact;
import es.in2.vcverifier.shared.domain.model.audit.AuditEntry;
import es.in2.vcverifier.shared.domain.model.audit.SystemActor;
import es.in2.vcverifier.shared.domain.port.AuditTrailPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.context.annotation.Primary;
import org.springframework.stereotype.Component;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.function.Supplier;

import static org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW;

/**
 * Hands the entries of the use cases to the audit outbox starter. {@code stage} joins the transaction that
 * is already active; the other staging method opens one of its own, since the starter never does (EC-09).
 *
 * <p>The no-op adapter only exists when this one does not; {@code @Primary} states that precedence for
 * static analysis, which does not evaluate the conditions.
 */
@Slf4j
@Component
@Primary
@ConditionalOnBooleanProperty("auditoria.publisher.enabled")
public class StarterAuditTrailAdapter implements AuditTrailPort {

    private final AuditPublisher publisher;
    private final TransactionTemplate ownTransaction;

    public StarterAuditTrailAdapter(AuditPublisher publisher, PlatformTransactionManager transactionManager) {
        this.publisher = publisher;
        this.ownTransaction = new TransactionTemplate(transactionManager);
        this.ownTransaction.setPropagationBehavior(PROPAGATION_REQUIRES_NEW);
    }

    @Override
    public void stage(AuditEntry entry) {
        try {
            publisher.stage(draftOf(entry));
        } catch (RuntimeException error) {
            reportFailure(entry, error);
            throw error;
        }
    }

    @Override
    public void stageInNewTransaction(AuditEntry entry) {
        try {
            ownTransaction.executeWithoutResult(_ -> publisher.stage(draftOf(entry)));
        } catch (RuntimeException error) {
            reportFailure(entry, error);
            throw error;
        }
    }

    @Override
    public <T> T asSystem(String tenant, String actorId, Supplier<T> action) {
        try (var _ = AuditContexts.system(tenant, actorId)) {
            return action.get();
        }
    }

    @Override
    public <T> T asSystem(String tenant, SystemActor actor, Supplier<T> action) {
        AuditActor auditActor = new AuditActor(
                ActorKind.SYSTEM, actor.id(), actor.name(), null, actor.organization(), actor.attestationId());
        try (var _ = AuditContexts.open(new AuditContext(tenant, null, null, auditActor))) {
            return action.get();
        }
    }

    @Override
    public <T> T withCorrelationId(String correlationId, Supplier<T> action) {
        try (var _ = AuditContexts.withCorrelationId(correlationId)) {
            return action.get();
        }
    }

    private static AuditDraft draftOf(AuditEntry entry) {
        AuditFact fact = AuditFact.builder(entry.type().catalogName())
                .action(entry.type().action())
                .resource(entry.resource())
                .details(entry.details())
                .build();
        return switch (entry.result()) {
            case SUCCESS -> AuditDraft.success(fact);
            case DENIED -> AuditDraft.denied(fact, entry.reason());
            case FAILURE -> AuditDraft.failure(fact, entry.reason());
        };
    }

    /** Only the type and the kind of error are logged: the entry carries personal data. */
    private static void reportFailure(AuditEntry entry, RuntimeException error) {
        log.warn("action=stageAuditEvent status=failed eventType={} error={}",
                entry.type().catalogName(), error.getClass().getSimpleName());
    }
}
