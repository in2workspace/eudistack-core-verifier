package es.in2.vcverifier.sso.application.workflow;

import com.eudistack.tenancy.web.TenantContext;
import es.in2.vcverifier.oauth2.domain.model.AuthorizationContext;
import es.in2.vcverifier.shared.domain.model.AuthenticationResult;
import es.in2.vcverifier.shared.domain.model.LoginMethod;
import es.in2.vcverifier.shared.domain.model.TenantSsoConfig;
import es.in2.vcverifier.shared.domain.util.OriginNormalizer;
import es.in2.vcverifier.shared.domain.port.TenantSsoConfigPort;
import es.in2.vcverifier.sso.application.service.AuthenticationSnapshot;
import es.in2.vcverifier.sso.domain.model.SsoSessionAuthentication;
import es.in2.vcverifier.sso.domain.model.ReuseDecision;
import es.in2.vcverifier.sso.domain.model.SsoAuditEvent;
import es.in2.vcverifier.sso.domain.model.SsoSession;
import es.in2.vcverifier.sso.domain.model.SsoSessionId;
import es.in2.vcverifier.sso.domain.model.SsoSessionTtl;
import es.in2.vcverifier.sso.domain.model.TenantSsoCatalog;
import es.in2.vcverifier.sso.domain.service.TenantSsoPolicy;
import es.in2.vcverifier.sso.domain.port.SsoAuditPort;
import es.in2.vcverifier.sso.domain.port.SsoCredentialCipherPort;
import es.in2.vcverifier.sso.domain.port.SsoMetricsPort;
import es.in2.vcverifier.sso.domain.port.SsoSessionRepositoryPort;
import es.in2.vcverifier.verifier.application.workflow.ReuseSsoSessionWorkflow;
import es.in2.vcverifier.verifier.domain.service.AuthorizationResponseProcessorService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.stereotype.Component;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

import static es.in2.vcverifier.shared.domain.util.LogSanitizer.rootCauseName;

@Slf4j
@Component
public class ReuseSsoSessionWorkflowImpl implements ReuseSsoSessionWorkflow {

    private static final Duration THROTTLE_INTERVAL = Duration.ofMinutes(1);

    private final TenantSsoConfigPort configPort;
    private final SsoSessionRepositoryPort sessionRepository;
    private final Clock clock;
    private final SsoAuditPort auditPort;
    private final SsoMetricsPort metricsPort;
    private final RegisteredClientRepository registeredClientRepository;
    private final AuthorizationResponseProcessorService authorizationResponseProcessorService;
    private final SsoCredentialCipherPort credentialCipherPort;

    public ReuseSsoSessionWorkflowImpl(
            TenantSsoConfigPort configPort,
            SsoSessionRepositoryPort sessionRepository,
            Clock clock,
            SsoAuditPort auditPort,
            SsoMetricsPort metricsPort,
            RegisteredClientRepository registeredClientRepository,
            AuthorizationResponseProcessorService authorizationResponseProcessorService,
            SsoCredentialCipherPort credentialCipherPort
    ) {
        this.configPort = configPort;
        this.sessionRepository = sessionRepository;
        this.clock = clock;
        this.auditPort = auditPort;
        this.metricsPort = metricsPort;
        this.registeredClientRepository = registeredClientRepository;
        this.authorizationResponseProcessorService = authorizationResponseProcessorService;
        this.credentialCipherPort = credentialCipherPort;
    }

    @Override
    public Result reuse(
            String tenantSlug,
            String ssoCookieValue,
            AuthorizationContext ctx,
            String clientId,
            String correlationId
    ) {
        Instant now = Instant.now(clock);

        // 1. CONFIG
        Optional<TenantSsoConfig> configOpt = configPort.getByTenant(tenantSlug);
        if (configOpt.isEmpty() || !configOpt.get().ssoEnabled()) {
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        SsoSessionTtl ttl = configPort.resolveTtl(tenantSlug);

        // 2. SESSION ID FROM COOKIE
        if (ssoCookieValue == null || ssoCookieValue.isBlank()) {
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        SsoSessionId sessionId = SsoSessionId.of(ssoCookieValue);

        // 3. SESSION LOOKUP — separar fallo de BD de sesión no encontrada
        Optional<SsoSession> maybeSession;
        try {
            maybeSession = sessionRepository.findActiveById(sessionId, tenantSlug);
        } catch (Exception ex) {
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_PERSIST_ERROR)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .outcome("REPOSITORY_FAILURE")
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        if (maybeSession.isEmpty()) {
            // AC-04: detectar intento cross-tenant antes de denegar
            sessionRepository.findById(sessionId)
                    .filter(s -> !tenantSlug.equals(s.getTenant()))
                    .ifPresent(s -> auditPort.publish(
                            SsoAuditEvent.builder()
                                    .eventType(SsoAuditEvent.EventType.SSO_CROSS_TENANT_ATTEMPT)
                                    .tenant(tenantSlug)
                                    .clientId(clientId)
                                    .holderHash(s.getHolderHash())
                                    .outcome("CROSS_TENANT_BLOCKED")
                                    .correlationId(correlationId)
                                    .occurredAt(now)
                                    .build()
                    ));
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        SsoSession session = maybeSession.get();

        // 4. IDLE TTL — comprobación combinada (abs TTL ya filtrada en SQL)
        if (!session.isValid(now, ttl.idle())) {
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        // 5. POLICY AD-2: (1) cliente registrado en OAuth server, (2) sesión vigente (abs TTL),
        //                  (3) cliente en catálogo SSO del tenant — EC-01
        boolean clientRegistered = registeredClientRepository.findByClientId(clientId) != null;
        TenantSsoCatalog catalog = configPort.resolveEligibleClients(tenantSlug);

        TenantSsoPolicy policy = new TenantSsoPolicy(clock, ttl.absolute().toSeconds());
        Long maxAgeSeconds = ctx != null ? ctx.maxAge() : null;
        ReuseDecision decision = policy.evaluate(
                session.getTenant(), tenantSlug, session.getEstablishedAt(),
                clientRegistered, catalog, clientId, maxAgeSeconds
        );

        if (decision == ReuseDecision.REJECT_CATALOG) {
            // AC-03 / US-05: cliente no figura en catálogo SSO → interaction_required
            // AC-05: el contrato de la Story exige explícitamente reason=client_not_eligible
            // en este evento (además de outcome, que ya distinguía el motivo internamente).
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_REUSE_DENIED)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .holderHash(session.getHolderHash())
                            .outcome("CATALOG_REJECTED")
                            .reason("client_not_eligible")
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.INTERACTION_REQUIRED, null);
        }

        if (decision != ReuseDecision.ALLOWED) {
            // REJECT_SESSION, REJECT_UNREGISTERED_CLIENT, CROSS_TENANT u otro motivo → login_required
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_REUSE_DENIED)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .holderHash(session.getHolderHash())
                            .outcome(decision.name())
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        // 7. COMPLETE THE AUTHORIZATION — no VP is re-presented on reuse, so the credential
        // claims come from the encrypted snapshot persisted alongside the session row at
        // establishment time (EUD-149: EstablishSsoSessionWorkflow / sso_session.credential_snapshot
        // — replaces the previous non-distributed in-memory cache, which failed closed whenever
        // establishment and reuse landed on different replicas). A missing/undecryptable
        // snapshot (session predates this migration, wrong/rotated key, tampered ciphertext)
        // fails closed to LOGIN_REQUIRED rather than issuing a code without claims.
        AuthenticationResult authentication = decryptAuthenticationSnapshot(
                tenantSlug, sessionId, session.getCredentialSnapshotCiphertext(), session.getEstablishedAt());
        if (authentication == null) {
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_REUSE_DENIED)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .holderHash(session.getHolderHash())
                            .outcome("CREDENTIAL_SNAPSHOT_MISSING")
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        ReuseDecision authenticationDecision = policy.evaluateAuthentication(
                SsoSessionAuthentication.of(authentication),
                ctx != null && ctx.loginMethods() != null ? ctx.loginMethods() : List.of(LoginMethod.WALLET),
                ctx != null ? ctx.essentialLevel() : null,
                ctx != null && ctx.attestationScopes());
        if (authenticationDecision != ReuseDecision.ALLOWED) {
            if (authenticationDecision == ReuseDecision.REJECT_CERTIFICATE_EXPIRED) {
                terminateExpiredCertificateSession(sessionId, tenantSlug);
            }
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_REUSE_DENIED)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .holderHash(session.getHolderHash())
                            .outcome(authenticationDecision.name())
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        // 6. THROTTLE UPDATE — non-blocking (R-3 / NFR-P-549-01): la respuesta al cliente
        // no espera el UPDATE; el fallo se registra pero no afecta al resultado de reuse.
        // ADR-108/DELTA-02: piggyback de recordClientActivity en el mismo bloque async —
        // recordClientActivity es un upsert idempotente, por lo que el mismo cadencing que
        // el touch de last_used_at es suficiente para mantener sso_session_client al día.
        if (Duration.between(session.getLastUsedAt(), now).compareTo(THROTTLE_INTERVAL) >= 0) {
            // EUD-386: the common pool is not an Executor bean, so the SDK does not carry the tenant to it:
            // the task binds it again, or its transaction would not reach <slug>_verifier.
            CompletableFuture.runAsync(() -> {
                try {
                    TenantContext.runWithTenant(tenantSlug, () -> {
                        sessionRepository.updateLastUsedAt(sessionId, tenantSlug, now);
                        sessionRepository.recordClientActivity(sessionId, tenantSlug, clientId);
                    });
                } catch (Exception ex) {
                    // Class names only at WARN (a driver message may echo the full session id);
                    // the throwable goes to DEBUG.
                    log.warn("sso_touch_failed session={} tenant={} error={} rootCause={}", prefix8(sessionId.getValue()),
                            tenantSlug, ex.getClass().getSimpleName(), rootCauseName(ex));
                    log.debug("sso_touch_failed session={} tenant={}", prefix8(sessionId.getValue()), tenantSlug, ex);
                }
            });
        }

        RegisteredClient registeredClient = registeredClientRepository.findByClientId(clientId);

        // SEC: a code must never be issued for a redirect_uri that isn't registered to THIS
        // client — mirrors CustomAuthorizationRequestConverter#validateRedirectUri, which every
        // other authorization path in this codebase runs before dispatching a redirect. Full-URI
        // match (not just origin): the origin-level allowlist elsewhere is not a substitute.
        String normalizedRequested = OriginNormalizer.normalizeUri(ctx.redirectUri());
        boolean redirectUriRegistered = normalizedRequested != null
                && registeredClient.getRedirectUris().stream()
                        .anyMatch(registered -> normalizedRequested.equals(OriginNormalizer.normalizeUri(registered)));
        if (!redirectUriRegistered) {
            auditPort.publish(
                    SsoAuditEvent.builder()
                            .eventType(SsoAuditEvent.EventType.SSO_REUSE_DENIED)
                            .tenant(tenantSlug)
                            .clientId(clientId)
                            .holderHash(session.getHolderHash())
                            .outcome("REDIRECT_URI_MISMATCH")
                            .correlationId(correlationId)
                            .occurredAt(now)
                            .build()
            );
            return new Result(Result.Status.LOGIN_REQUIRED, null);
        }

        Set<String> scopes = ctx.scope() == null
                ? Set.of()
                : Arrays.stream(ctx.scope().split(" ")).filter(s -> !s.isBlank()).collect(Collectors.toSet());

        String redirectUrl = authorizationResponseProcessorService.issueCodeForReusedSession(
                clientId,
                ctx.redirectUri(),
                scopes,
                ctx.state(),
                ctx.codeChallenge(),
                ctx.codeChallengeMethod(),
                ctx.clientNonce(),
                authentication,
                ctx.issuer(),
                correlationId
        );

        // 8. AUDIT
        auditPort.publish(
                SsoAuditEvent.builder()
                        .eventType(SsoAuditEvent.EventType.SSO_SESSION_REUSED)
                        .tenant(tenantSlug)
                        .clientId(clientId)
                        .holderHash(session.getHolderHash())
                        .outcome("REUSED")
                        .correlationId(correlationId)
                        .occurredAt(now)
                        .build()
        );

        metricsPort.recordReuse(tenantSlug, clientId);
        metricsPort.recordOid4vpAvoided(tenantSlug);

        return new Result(Result.Status.ALLOWED, redirectUrl);
    }

    /**
     * EUD-149: descifra el snapshot persistido en {@code sso_session.credential_snapshot}.
     * {@code null} en cualquiera de estos casos (nunca lanza, todos fail-closed en el caller):
     * ciphertext ausente, clave incorrecta/rotada, ciphertext corrupto, o JSON descifrado
     * pero no parseable.
     */
    private AuthenticationResult decryptAuthenticationSnapshot(String tenant, SsoSessionId sessionId, byte[] ciphertext,
                                                               Instant establishedAt) {
        if (ciphertext == null) {
            return null;
        }
        Optional<String> json = credentialCipherPort.decrypt(tenant, sessionId.getValue(), ciphertext);
        if (json.isEmpty()) {
            return null;
        }
        Optional<AuthenticationResult> authentication = AuthenticationSnapshot.read(json.get(), establishedAt);
        if (authentication.isEmpty()) {
            log.warn("event=sso_credential_snapshot_corrupt tenant={} session={}", tenant, prefix8(sessionId.getValue()));
            return null;
        }
        return authentication.get();
    }

    private void terminateExpiredCertificateSession(SsoSessionId sessionId, String tenant) {
        try {
            sessionRepository.terminateActive(sessionId, tenant);
            log.info("event=sso_session_certificate_expired tenant={} session={}", tenant, prefix8(sessionId.getValue()));
        } catch (RuntimeException e) {
            log.warn("event=sso_session_terminate_failed tenant={} session={} error={}", tenant,
                    prefix8(sessionId.getValue()), e.getClass().getSimpleName());
        }
    }

    /** NFR-S-547-02: the session id is the SSO cookie value — never log it in full, 8-char prefix only. */
    private static String prefix8(String s) {
        if (s == null) return "null";
        return s.length() <= 8 ? s : s.substring(0, 8);
    }
}
