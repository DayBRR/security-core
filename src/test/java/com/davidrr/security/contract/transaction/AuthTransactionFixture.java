package com.davidrr.security.contract.transaction;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import java.time.*;
import java.util.*;
import java.util.function.Consumer;

/** Source TCK adapter SPI. A backend supplies isolated independent units and an independent,
 * coherent committed observer covering ALL mandatory resources. No production hooks or test JAR.
 * Synthetic time/fault controls below are test inputs, never application configuration defaults.
 * SQL adapters must additionally exercise real constraints, I/O cancellation, restore/overflow and
 * multiple processes; this in-memory reference cannot establish those properties.
 */
public interface AuthTransactionFixture extends AutoCloseable {
    Instant NOW = Instant.parse("2026-01-01T00:00:00Z");
    SecurityIdentity ALICE = new SecurityIdentity("fixture", "alice-sentinel");
    SecurityIdentity BOB = new SecurityIdentity("fixture", "bob-sentinel");

    enum Boundary {
        POOL, LOCK, QUERY, BEFORE_CREATE, AFTER_CREATE, BEFORE_CONSUME, AFTER_CONSUME,
        BEFORE_INSERT, AFTER_INSERT, BEFORE_LINK, AFTER_LINK, BEFORE_MARKER, AFTER_MARKER,
        BEFORE_CLOSE, AFTER_CLOSE, BEFORE_REVISION, AFTER_REVISION,
        SIGN, BEFORE_EVIDENCE, AFTER_EVIDENCE, FLUSH, BEFORE_COMMIT, AFTER_DURABLE_BEFORE_ACK, AFTER_ACK
    }
    enum CommitMode { CONFIRMED, ROLLBACK, UNKNOWN_NOT_DURABLE, UNKNOWN_DURABLE }
    enum Corruption { DUPLICATE_DIGEST, DUPLICATE_SESSION, BRANCH, CYCLE, CHANGE_OWNER, LOST_ID, STALE_SAVE }
    interface Budget extends AuthOperationBudget { void elapse(Duration elapsed); }
    record Session(SecurityIdentity owner, boolean closed, Optional<SessionCloseReason> reason) {}
    record Account(SecurityRevision revision, boolean admitted, long material) {}
    record Observation(Map<SecurityIdentity, Account> accounts, Map<SessionId, Session> sessions,
                       Map<RefreshDigest, RefreshTokenView> tokens,
                       Map<RefreshDigest, List<RefreshDigest>> successors, int evidence, int advances) {
        public Observation {
            accounts = Map.copyOf(accounts); sessions = Map.copyOf(sessions); tokens = Map.copyOf(tokens);
            Map<RefreshDigest, List<RefreshDigest>> copied = new HashMap<>();
            successors.forEach((k,v) -> copied.put(k, List.copyOf(v))); successors = Map.copyOf(copied);
        }
    }
    record Counts(int callbacks, int commits, int publications, int returned, int defectHits, int boundaryHits) {}

    AuthUnitOfWork units();
    AccountIssueStatePort accounts();
    CredentialIssueBinding credentials();
    AccountRevisionWriter revisions();
    AtomicRefreshSessionStore store();
    Budget budget();
    CredentialIssueProof authenticate(SecurityIdentity identity);
    void expire(CredentialIssueProof proof);
    void invalidateFence(AccountIssueLease lease);
    void changeAccount(AuthTransaction tx, AccountIssueLease lease, boolean admitted, boolean changeMaterial);
    void corrupt(AuthTransaction tx, AccountIssueLease lease, Corruption corruption, RefreshDigest digest);
    void materializeExpired(AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest, Instant now);
    void mandatoryEvidence(AuthTransaction tx);
    void sign(AuthTransaction tx);
    void publish();
    void ambient(Runnable work);
    void hook(Consumer<Boundary> hook);
    void failAt(Boundary boundary);
    void commitMode(CommitMode mode);
    Observation observe();
    Counts counts();
    @Override void close();

    static RefreshDigest digest(int n) { return new RefreshDigest(String.format("%064x", n)); }
    default SessionId login(SecurityIdentity identity, RefreshDigest digest) {
        CredentialIssueProof proof = authenticate(identity);
        return units().committed(budget(), tx -> {
            AccountIssueLease lease = accounts().acquire(tx, credentials().identity(proof));
            credentials().requireCurrent(tx, lease, proof);
            return store().create(tx, lease, new NewRefreshSession(digest, NOW, NOW.plusSeconds(60)));
        });
    }
    default ConsumeResult rotate(RefreshDigest current, RefreshDigest next) {
        RefreshOwner hint = store().locateOwner(current, budget()).orElseThrow();
        return units().committed(budget(), tx -> store().consumeAndCreate(tx,
                accounts().acquire(tx, hint.identity()), new RotationCommand(current, next, NOW.plusSeconds(1), NOW.plusSeconds(120))));
    }
    /** Fixture-only ACCOUNT composition with synthetic eligibility already established. No classifier. */
    default boolean replay(RefreshDigest consumed) {
        RefreshOwner owner = store().locateOwner(consumed, budget()).orElseThrow();
        boolean first = units().committed(budget(), tx -> {
            AccountIssueLease lease = accounts().acquire(tx, owner.identity());
            if (!store().recordReplayOnce(tx, lease, consumed, NOW.plusSeconds(2))) return false;
            store().revokeAll(tx, lease, SessionCloseReason.REPLAY, NOW.plusSeconds(2));
            revisions().advance(tx, lease, AccountInvalidationCause.REPLAY_CONFIRMED);
            mandatoryEvidence(tx);
            return true; // internal denial value, not a public success
        });
        return first;
    }
}
