package es.in2.vcverifier.sso.infrastructure.persistence;

import com.eudistack.tenancy.web.TenantContext;
import es.in2.vcverifier.shared.domain.model.AssuranceLevel;
import es.in2.vcverifier.shared.domain.model.LoginMethod;
import es.in2.vcverifier.sso.domain.exception.SsoSessionRepositoryException;
import es.in2.vcverifier.sso.domain.model.SsoSession;
import es.in2.vcverifier.sso.domain.model.SsoSessionAuthentication;
import es.in2.vcverifier.sso.domain.model.SsoSessionId;
import es.in2.vcverifier.sso.domain.model.SsoSessionState;
import es.in2.vcverifier.sso.domain.port.SsoSessionRepositoryPort;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Repository;

import javax.sql.DataSource;
import java.sql.Array;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static es.in2.vcverifier.shared.domain.util.LogSanitizer.rootCauseName;

/**
 * SSO sessions of the tenant of the current transaction (EUD-386). The SDK pool ({@code TenantAwareDataSource})
 * runs {@code SET LOCAL ROLE "role_tenant_<slug>"} and {@code SET LOCAL search_path} to {@code <slug>_verifier} on
 * the first statement of each transaction, so the schema itself isolates the tenants: no statement filters by a
 * tenant column, which V10 drops.
 *
 * <p>The tenant the port receives must be the one bound in {@link TenantContext}: a call for another tenant, or
 * without a bound tenant, fails before reaching the database instead of reading the wrong schema.
 */
@Repository
@Slf4j
public class SsoSessionJdbcRepository implements SsoSessionRepositoryPort {

    private final DataSource dataSource;
    private final Clock clock;

    private final int statementTimeoutMs = 5_000;

    private final int failureThreshold = 5;
    private final long openMillis = 60_000;
    private final AtomicInteger failureCounter = new AtomicInteger(0);
    private volatile long openUntil = 0L;

    public SsoSessionJdbcRepository(DataSource dataSource, Clock clock) {
        this.dataSource = dataSource;
        this.clock = clock;
    }

    // =========================================================
    // VALIDATION + CIRCUIT BREAKER
    // =========================================================

    /**
     * The tenant of the current transaction, checked against the one the caller names.
     *
     * @throws IllegalStateException if no tenant is bound, or the bound one is another
     */
    private static String transactionTenant(String requested) {
        String bound = TenantContext.current().orElseThrow(() ->
                new IllegalStateException("No tenant bound: SSO sessions are only read or written inside a tenant"));
        if (requested != null && !requested.equals(bound)) {
            throw new IllegalStateException("The requested tenant is not the tenant of the transaction");
        }
        return bound;
    }

    private void checkCircuit() {
        long now = System.currentTimeMillis();
        if (openUntil > now) {
            throw new IllegalStateException("SSO repository circuit is open until " + openUntil);
        }
    }

    private void recordSuccess() {
        failureCounter.set(0);
        openUntil = 0L;
    }

    private void recordFailure() {
        int f = failureCounter.incrementAndGet();
        if (f >= failureThreshold) {
            openUntil = System.currentTimeMillis() + openMillis;
            log.warn("SSO repository circuit opened for {} ms after {} consecutive failures", openMillis, f);
        }
    }

    /** NFR-S-547-02: never log session id or holder hash in full — 8-char prefix only. */
    // =========================================================
    private static String prefix8(String s) {
        // DB CONFIG
        if (s == null) return "null";
        // =========================================================
        return s.length() <= 8 ? s : s.substring(0, 8);
    }

    // =========================================================
    // DB CONFIG
    // =========================================================

    private void setStatementTimeout(Connection c) throws SQLException {
        String sql = "SELECT set_config('statement_timeout', ?, true)";
        try (PreparedStatement s = c.prepareStatement(sql)) {
            s.setString(1, String.valueOf(statementTimeoutMs));
            s.execute();
        }
    }

    // =========================================================
    // TRANSACTION
    // `set_config(..., true)` (is_local=true, statement_timeout) only persists within an
    // active transaction — a connection with autocommit=true reverts it before the business
    // statement runs. Every method below must run its business statement inside the same
    // transaction as this call.
    //
    // Tenant isolation (EUD-386): autocommit goes off before the first statement, so that first
    // statement (setStatementTimeout) is where the SDK pool runs SET LOCAL ROLE and SET LOCAL
    // search_path to <slug>_verifier. Both end with the transaction. No @Transactional on top.
    // =========================================================

    @FunctionalInterface
    private interface SqlOperation<T> {
        T execute(Connection c) throws SQLException;
    }

    /** Runs {@code op} inside a real transaction so `statement_timeout` applies to the business statement. */
    private <T> T inTransaction(SqlOperation<T> op) throws SQLException {
        try (Connection c = dataSource.getConnection()) {
            c.setAutoCommit(false);
            try {
                setStatementTimeout(c);
                T result = op.execute(c);
                c.commit();
                return result;
            } catch (SQLException | RuntimeException e) {
                c.rollback();
                throw e;
            } finally {
                c.setAutoCommit(true);
            }
        }
    }

    // =========================================================
    // SAVE
    // =========================================================

    @Override
    public SsoSession save(SsoSession session) {
        String tenant = transactionTenant(session.getTenant());
        checkCircuit();

        String insertSql = """
            INSERT INTO sso_session
             (id, holder_hash, established_at, expires_at, last_used_at, state, credential_snapshot,
              auth_method, acr, amr, certificate_not_after)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(insertSql)) {
                    bindSession(c, ps, session);
                    ps.executeUpdate();
                    recordSuccess();
                    return session;
                } catch (SQLException e) {
                    if (!isUniqueViolation(e)) {
                        // Class names only at WARN: a PostgreSQL error detail may echo the full session id.
                        log.warn("Insert failed for session {}... error={} rootCause={}", prefix8(session.getId().getValue()),
                                e.getClass().getSimpleName(), rootCauseName(e));
                        log.debug("Insert failed for session {}...", prefix8(session.getId().getValue()), e);
                        throw e;
                    }

                    log.info("Unique active session exists for tenant={} holderHash={}... - attempting supersede and retry",
                            tenant, prefix8(session.getHolderHash()));
                    supersedeActiveInConnection(c, tenant, session.getHolderHash(), null);

                    try (PreparedStatement ps2 = c.prepareStatement(insertSql)) {
                        bindSession(c, ps2, session);
                        ps2.executeUpdate();
                        recordSuccess();
                        return session;
                    }
                }
            });
        } catch (SQLException ex) {
            recordFailure();
            throw new SsoSessionRepositoryException("Failed to persist SSO session", ex);
        }
    }

    private void bindSession(Connection c, PreparedStatement ps, SsoSession session) throws SQLException {
        ps.setObject(1, session.getId().getValue());
        ps.setString(2, session.getHolderHash());
        ps.setObject(3, session.getEstablishedAt().atOffset(ZoneOffset.UTC));
        ps.setObject(4, session.getExpiresAt().atOffset(ZoneOffset.UTC));
        ps.setObject(5, session.getLastUsedAt().atOffset(ZoneOffset.UTC));
        ps.setString(6, session.getState().name());
        ps.setBytes(7, session.getCredentialSnapshotCiphertext());
        SsoSessionAuthentication authentication = session.getAuthentication();
        ps.setString(8, authentication.method().value());
        ps.setString(9, authentication.acr() == null ? null : authentication.acr().acrValue());
        ps.setArray(10, c.createArrayOf("text", authentication.amr().toArray()));
        ps.setObject(11, authentication.certificateNotAfter() == null
                ? null : authentication.certificateNotAfter().atOffset(ZoneOffset.UTC));
    }

    @Override
    public Optional<SsoSession> findActiveByTenantAndHolder(String tenant, String holderHash) {
        String sessionTenant = transactionTenant(tenant);
        checkCircuit();

        String sql = """
        SELECT id, holder_hash, established_at, expires_at, last_used_at, state, credential_snapshot,
               auth_method, acr, amr, certificate_not_after
        FROM sso_session
        WHERE holder_hash = ?
          AND state = 'ACTIVE'
        LIMIT 1
    """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setString(1, holderHash);

                    try (ResultSet rs = ps.executeQuery()) {
                        recordSuccess();
                        return rs.next() ? Optional.of(sessionFromResultSet(rs, sessionTenant)) : Optional.empty();
                    }
                }
            });
        } catch (SQLException e) {
            log.debug("findActiveByTenantAndHolder error: {}", e.getMessage());
            recordFailure();
            return Optional.empty();
        }
    }

    // =========================================================
    // FIND ACTIVE BY ID
    // =========================================================

    @Override
    public Optional<SsoSession> findActiveById(SsoSessionId sessionId, String tenant) {
        String sessionTenant = transactionTenant(tenant);
        checkCircuit();

        String sql = """
            SELECT id, holder_hash, established_at, expires_at, last_used_at, state, credential_snapshot,
               auth_method, acr, amr, certificate_not_after
            FROM sso_session
            WHERE id = ?
              AND state = 'ACTIVE'
              AND expires_at > now()
            LIMIT 1
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, sessionId.getValue());

                    try (ResultSet rs = ps.executeQuery()) {
                        recordSuccess();
                        return rs.next() ? Optional.of(sessionFromResultSet(rs, sessionTenant)) : Optional.empty();
                    }
                }
            });
        } catch (SQLException _) {
            recordFailure();
            return Optional.empty();
        }
    }

    // =========================================================
    // FIND BY ID (any state). Since EUD-386 it only sees the schema of the bound tenant: a session id
    // of another tenant is not found, which callers already treat as not reusable (AC-04).
    // =========================================================

    @Override
    public Optional<SsoSession> findById(SsoSessionId sessionId) {
        String sessionTenant = transactionTenant(null);
        checkCircuit();

        String sql = """
            SELECT id, holder_hash, established_at, expires_at, last_used_at, state, credential_snapshot,
               auth_method, acr, amr, certificate_not_after
            FROM sso_session
            WHERE id = ?
            LIMIT 1
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, sessionId.getValue());

                    try (ResultSet rs = ps.executeQuery()) {
                        recordSuccess();
                        return rs.next() ? Optional.of(sessionFromResultSet(rs, sessionTenant)) : Optional.empty();
                    }
                }
            });
        } catch (SQLException _) {
            recordFailure();
            return Optional.empty();
        }
    }

    // =========================================================
    // UPDATE LAST USED AT — touch idle (introducido en US-02/03)
    // NFR-P-549-01 / R-3: llamado de forma no bloqueante desde ReuseSsoSessionWorkflowImpl
    // (CompletableFuture.runAsync) con throttle 1 update/min en el workflow.
    //
    // El UPDATE se resuelve por PK (id) + filtro state='ACTIVE' dentro del esquema del tenant
    // (EUD-386): sin índice adicional necesario para esta operación.
    //
    // Diseño de circuit breaker: checkCircuit() se consulta (si el CB está abierto
    // por fallos críticos, no tiene sentido intentar el touch), pero los fallos de
    // esta operación NO abren el CB (no se llama recordFailure()) porque es best-effort:
    // un fallo de touch no debe bloquear save() ni findActiveById().
    // =========================================================

    @Override
    public void updateLastUsedAt(SsoSessionId sessionId, String tenant, Instant lastUsedAt) {
        transactionTenant(tenant);
        checkCircuit();

        String sql = """
            UPDATE sso_session
            SET last_used_at = ?
            WHERE id = ?
              AND state = 'ACTIVE'
        """;

        try {
            inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, OffsetDateTime.ofInstant(lastUsedAt, ZoneOffset.UTC));
                    ps.setObject(2, sessionId.getValue());

                    int updated = ps.executeUpdate();
                    if (updated == 0) {
                        log.debug("sso_touch_noop session={}... tenant={} — session GCed or missing",
                                prefix8(sessionId.getValue()), tenant);
                    }

                    recordSuccess();
                    return null;
                }
            });
        } catch (SQLException e) {
            // Best-effort: no registrar como fallo de CB para no afectar operaciones críticas.
            log.warn("sso_touch_db_error session={}... tenant={} error={}",
                    prefix8(sessionId.getValue()), tenant, e.getMessage());
            throw new SsoSessionRepositoryException("Failed update last_used_at", e);
        }
    }

    // =========================================================
    // SUPERSEDE
    // =========================================================

    @Override
    public void supersedeActive(String tenant, String holderHash, String browserSessionId) {
        transactionTenant(tenant);
        checkCircuit();

        try {
            inTransaction(c -> {
                supersedeActiveInConnection(c, tenant, holderHash, browserSessionId);
                recordSuccess();
                return null;
            });
        } catch (SQLException e) {
            recordFailure();
            throw new SsoSessionRepositoryException("Failed to supersede active SSO sessions", e);
        }
    }

    /** Supersede within an already-open connection/transaction — reused by {@link #save} retry path. */
    private void supersedeActiveInConnection(Connection c, String tenant, String holderHash, String browserSessionId)
            throws SQLException {
        String sql = """
            UPDATE sso_session
            SET state = 'SUPERSEDED'
            WHERE state = 'ACTIVE'
              AND (holder_hash = ? OR id = ?)
        """;
        try (PreparedStatement ps = c.prepareStatement(sql)) {
            ps.setString(1, holderHash);
            ps.setString(2, browserSessionId);
            int updated = ps.executeUpdate();
            // B6: NFR-S-547-02 — 8-char prefix of holder hash only
            log.info("Superseded {} rows for tenant={} holderHash={}...", updated, tenant, prefix8(holderHash));
        }
    }

    // =========================================================
    // TERMINATE ACTIVE — US-06 Single Logout (AC-01/AC-02/EC-01)
    // Idempotencia por rows-affected: 0 = ya TERMINATED/ausente (EC-01, no-op de dominio).
    // =========================================================

    @Override
    public int terminateActive(SsoSessionId sessionId, String tenant) {
        transactionTenant(tenant);
        checkCircuit();

        String sql = """
            UPDATE sso_session
            SET state = 'TERMINATED', terminated_at = ?
            WHERE id = ?
              AND state = 'ACTIVE'
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, OffsetDateTime.ofInstant(Instant.now(clock), ZoneOffset.UTC));
                    ps.setObject(2, sessionId.getValue());

                    int updated = ps.executeUpdate();
                    recordSuccess();
                    return updated;
                }
            });
        } catch (SQLException e) {
            recordFailure();
            throw new SsoSessionRepositoryException("Failed to terminate SSO session", e);
        }
    }

    // =========================================================
    // FIND CLIENTS BY SESSION — US-06 Single Logout (AD-5/ADR-108)
    // Callees a notificar por Back-Channel Logout; clavado por session_id (no por holder_hash).
    // Fail-open en lectura (mismo patrón que findActiveByTenantAndHolder/findActiveById):
    // un fallo de lectura de callees no debe impedir que la sesión ya invalidada complete
    // la redirección al iniciador.
    // =========================================================

    @Override
    public List<String> findClientsBySession(SsoSessionId sessionId, String tenant) {
        transactionTenant(tenant);
        checkCircuit();

        String sql = """
            SELECT DISTINCT client_id
            FROM sso_session_client
            WHERE session_id = ?
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    ps.setObject(1, sessionId.getValue());

                    try (ResultSet rs = ps.executeQuery()) {
                        List<String> clientIds = new ArrayList<>();
                        while (rs.next()) {
                            clientIds.add(rs.getString("client_id"));
                        }
                        recordSuccess();
                        return List.copyOf(clientIds);
                    }
                }
            });
        } catch (SQLException e) {
            log.warn("findClientsBySession error session={}... tenant={}: {}",
                    prefix8(sessionId.getValue()), tenant, e.getMessage());
            recordFailure();
            return List.of();
        }
    }

    // =========================================================
    // RECORD CLIENT ACTIVITY — US-06 (AD-5/ADR-108)
    // Upsert idempotente poblado por EstablishSsoSessionWorkflow (US-02) y
    // ReuseSsoSessionWorkflowImpl (US-03). Best-effort: nunca lanza — un fallo de tracking
    // no debe bloquear el establecimiento/reutilización de sesión (retrofit aditivo).
    // =========================================================

    @Override
    public void recordClientActivity(SsoSessionId sessionId, String tenant, String clientId) {
        transactionTenant(tenant);
        checkCircuit();

        String sql = """
            INSERT INTO sso_session_client (session_id, client_id, first_seen_at, last_used_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT (session_id, client_id)
            DO UPDATE SET last_used_at = EXCLUDED.last_used_at
        """;

        try {
            inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    OffsetDateTime now = OffsetDateTime.ofInstant(Instant.now(clock), ZoneOffset.UTC);
                    ps.setObject(1, sessionId.getValue());
                    ps.setString(2, clientId);
                    ps.setObject(3, now);
                    ps.setObject(4, now);

                    ps.executeUpdate();
                    recordSuccess();
                    return null;
                }
            });
        } catch (SQLException e) {
            // Best-effort (ADR-108): no propagar — no debe romper establish/reuse.
            // Class names only at WARN: a PostgreSQL error detail (e.g. an FK violation) may echo the
            // full session id. The throwable goes to DEBUG.
            log.warn("sso_session_client_record_failed session={}... tenant={} error={} rootCause={}",
                    prefix8(sessionId.getValue()), tenant, e.getClass().getSimpleName(), rootCauseName(e));
            log.debug("sso_session_client_record_failed session={}... tenant={}", prefix8(sessionId.getValue()), tenant, e);
        }
    }

    // =========================================================
    // REVOKE ALL BY TENANT
    // =========================================================

    @Override
    public int revokeAllByTenant(String tenant) {
        transactionTenant(tenant);
        checkCircuit();

        // The whole table: it only holds the sessions of this tenant (EUD-386).
        String sql = """
            DELETE FROM sso_session
        """;

        try {
            return inTransaction(c -> {
                try (PreparedStatement ps = c.prepareStatement(sql)) {
                    int deleted = ps.executeUpdate();
                    recordSuccess();
                    log.info("Emergency revoke tenant={} count_revoked={}", tenant, deleted);
                    return deleted;
                }
            });
        } catch (SQLException e) {
            recordFailure();
            throw new SsoSessionRepositoryException(
                    "Failed to revoke all SSO sessions for tenant " + tenant, e);
        }
    }

    // =========================================================
    // HELPERS
    // =========================================================

    private boolean isUniqueViolation(SQLException e) {
        // PostgreSQL unique_violation SQL state = 23505
        String sqlState = e.getSQLState();
        return sqlState != null && sqlState.equals("23505");
    }

    /** The row of {@code <slug>_verifier.sso_session}; the tenant is the one of the schema. */
    private SsoSession sessionFromResultSet(ResultSet rs, String tenant) throws SQLException {
        String id = rs.getString("id");
        String holderHash = rs.getString("holder_hash");

        Instant established = rs.getObject("established_at", OffsetDateTime.class).toInstant();
        Instant expires = rs.getObject("expires_at", OffsetDateTime.class).toInstant();
        String state = rs.getString("state");
        OffsetDateTime lastUsedAtDb = rs.getObject("last_used_at", OffsetDateTime.class);
        Instant lastUsedAt = (lastUsedAtDb != null) ? lastUsedAtDb.toInstant() : established;

        SsoSession session = SsoSession.reconstitute(
                SsoSessionId.of(id),
                tenant,
                holderHash,
                established,
                expires,
                lastUsedAt,
                SsoSessionState.valueOf(state)
        );
        session.attachCredentialSnapshot(rs.getBytes("credential_snapshot"));
        session.recordAuthentication(authenticationFromResultSet(rs));
        return session;
    }

    private static SsoSessionAuthentication authenticationFromResultSet(ResultSet rs) throws SQLException {
        String acr = rs.getString("acr");
        Array amr = rs.getArray("amr");
        OffsetDateTime certificateNotAfter = rs.getObject("certificate_not_after", OffsetDateTime.class);
        return new SsoSessionAuthentication(
                LoginMethod.fromValue(rs.getString("auth_method")),
                acr == null ? null : AssuranceLevel.fromAcrValue(acr).orElse(null),
                amr == null ? List.of() : List.of((String[]) amr.getArray()),
                certificateNotAfter == null ? null : certificateNotAfter.toInstant());
    }
}
