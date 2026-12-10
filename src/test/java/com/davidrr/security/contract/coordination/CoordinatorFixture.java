package com.davidrr.security.contract.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.jwt.issuance.AccessTokenIssuer;
import java.time.*;
import java.util.*;
import java.util.function.*;

/** Source-only coordinator TCK adapter. No test JAR or production storage certification.
 */
public interface CoordinatorFixture<C> extends AutoCloseable {
    enum Boundary {
        VERIFIED, IDENTITY, POOL, ACQUIRE, AFTER_BIND, AFTER_SIGN, BEFORE_CREATE, AFTER_CREATE,
        BEFORE_EVIDENCE, AFTER_EVIDENCE, BEFORE_COMMIT, AFTER_DURABLE_BEFORE_ACK, AFTER_ACK,
        BEFORE_ROTATE, AFTER_ROTATE, BEFORE_REPLAY, AFTER_REPLAY, BEFORE_REVOKE, AFTER_REVOKE,
        BEFORE_REVISION, AFTER_REVISION, AFTER_CLASSIFY
    }
    enum CommitMode { CONFIRMED, ROLLBACK, UNKNOWN_NOT_DURABLE, UNKNOWN_DURABLE }
    enum Defect { NONE, CLOSE_NO_OP, CLOSE_WRAPPER_ONLY, RESURRECT_ROLLBACK, EARLY_PUBLICATION, EVIDENCE_NO_OP,
        REPLAY_NO_DEDUP, EXTEND_LIFETIME, EARLY_REFRESH, DOUBLE_WINNER, SECOND_SUCCESSOR, REPEAT_REPLAY,
        ADVANCE_NO_EVIDENCE, AUTONOMOUS_EVIDENCE, PARTIAL_ROLLBACK, UNKNOWN_AS_ROLLBACK, POST_ACK_UNKNOWN, RESET_MAXIMUM }
    record OperationObservation(long id, boolean ack, boolean durable, int callbacks, int publications,
            String destination, List<Boundary> boundaries, Observation observation, int attempts, int partialAttempts,
            AuthenticationOutcome.Status publicStatus, AuthenticationOutcome.Reason publicReason, int consumes) {}
    record Evidence(SecurityIdentity account, long operation, AuthenticationEvidence.Event event, RefreshDigest incident) {}
    record Account(SecurityRevision revision, boolean admitted, long material) {}
    record Observation(Map<SecurityIdentity, Account> accounts,
            Map<SessionId, SessionLifetimeView> lifetimes, Map<RefreshDigest, RefreshTokenView> tokens,
            List<AuthenticationEvidence.Event> evidence, Map<RefreshDigest,List<RefreshDigest>> successors,
            Map<SecurityIdentity,Long> advances, List<Evidence> attributedEvidence) {
        public Observation(Map<SecurityIdentity,Account> accounts, Map<SessionId,SessionLifetimeView> lifetimes,
                Map<RefreshDigest,RefreshTokenView> tokens,List<AuthenticationEvidence.Event> evidence) {
            this(accounts,lifetimes,tokens,evidence,Map.of(),Map.of(),List.of());
        }
        public Observation {
            accounts = Map.copyOf(accounts); lifetimes = Map.copyOf(lifetimes);
            tokens = Map.copyOf(tokens); evidence = List.copyOf(evidence);
            Map<RefreshDigest,List<RefreshDigest>> edges=new HashMap<>(); successors.forEach((k,v)->edges.put(k,List.copyOf(v)));
            successors=Map.copyOf(edges); advances=Map.copyOf(advances); attributedEvidence=List.copyOf(attributedEvidence);
        }
    }
    record Counts(int callbacks, int commits, int returned, int signatures, int generates,
                  int closes, int earlyPublications, int publications, int defectHits) {}

    C good();
    C bad();
    SecurityIdentity identity();
    AuthenticationPolicy policy();
    LoginCredentialVerifier<C> verifier();
    CredentialIssueBinding binding();
    AuthUnitOfWork units();
    AccountIssueStatePort accounts();
    AtomicRefreshSessionStore store();
    BoundedRefreshSessionStore bounded();
    AccountRevisionWriter revisions();
    AccessTokenIssuer issuer();
    RefreshSecrets secrets();
    AuthenticationEvidence evidence();
    AuthenticationObserver observer();
    Clock clock();
    LongSupplier nanos();
    AuthOperationBudget directBudget();
    void driver(Function<C, AuthenticationOutcome> login);
    AuthenticationOutcome login(C credentials);
    void refreshDriver(Function<char[], AuthenticationOutcome> refresh);
    AuthenticationOutcome refresh(char[] presented);
    long operationId();
    List<OperationObservation> operationObservations();
    Observation observe();
    Counts counts();
    void publish(Object result);
    void hook(Consumer<Boundary> hook);
    void failAt(Boundary boundary);
    void commitMode(CommitMode mode);
    void ambient(Runnable work);
    void advance(Duration elapsed);
    void exhaust();
    CredentialIssueProof capturedProof();
    LoginCredentialVerifier.Attempt capturedAttempt();
    void expire(CredentialIssueProof proof);
    void invalidate(boolean admitted, boolean changeMaterial);
    void defect(Defect defect);
    @Override void close();
}
