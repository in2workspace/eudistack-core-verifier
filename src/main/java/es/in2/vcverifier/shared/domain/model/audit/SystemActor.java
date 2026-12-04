package es.in2.vcverifier.shared.domain.model.audit;

/**
 * A system as the actor of an audit event. {@code id} is mandatory; the rest is null when unknown, never blank.
 */
public record SystemActor(
        String id,
        String name,
        String organization,
        String attestationId
) {
}
