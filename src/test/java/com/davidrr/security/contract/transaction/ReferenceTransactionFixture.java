package com.davidrr.security.contract.transaction;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.*;

/** Synthetic single-process reference. Global lock is deliberately stronger than account ordering;
 * neither this lock nor these tests certify PostgreSQL, real I/O cancellation or multinode behavior.
 * Durable is a copy-on-publish aggregate, read by a separate observer path. Mutation variants alter
 * actual writes/lifecycle/publication; the observer and assertion code never consult their switches.
 */
public final class ReferenceTransactionFixture implements AuthTransactionFixture {
    enum Defect { NONE, N01, N02_ROTATION, N02_REPLAY, N03, N04, N05, N06, N07 }
    private static final ThreadLocal<Object> AMBIENT = new ThreadLocal<>();
    private final ReentrantLock lock = new ReentrantLock(true);
    private final ThreadLocal<Tx> current = new ThreadLocal<>();
    private final Set<Tx> transactions = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final Set<Lease> leases = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final Set<Proof> proofs = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final AtomicLong sequence = new AtomicLong();
    private final AtomicInteger callbacks = new AtomicInteger(), commits = new AtomicInteger(), publications = new AtomicInteger(),
            returned = new AtomicInteger(), defectHits = new AtomicInteger(), boundaryHits = new AtomicInteger();
    private final Defect defect;
    private volatile Consumer<Boundary> hook = p -> {};
    private volatile Boundary failure;
    private volatile CommitMode commitMode = CommitMode.CONFIRMED;
    private volatile Data durable = new Data();

    public ReferenceTransactionFixture() { this(Defect.NONE); }
    ReferenceTransactionFixture(Defect defect) {
        this.defect = defect;
        durable.accounts.put(ALICE, new Account(revision(), true, 1));
        durable.accounts.put(BOB, new Account(revision(), true, 1));
    }
    private SecurityRevision revision() { return new SecurityRevision("generation-v1", new UUID(0, sequence.incrementAndGet()).toString()); }
    private static final class Data {
        final Map<SecurityIdentity, Account> accounts = new HashMap<>();
        final Map<SessionId, Session> sessions = new HashMap<>();
        final Map<RefreshDigest, RefreshTokenView> tokens = new HashMap<>();
        final Map<RefreshDigest, List<RefreshDigest>> successors = new HashMap<>();
        int evidence, advances;
        Data copy() {
            Data c = new Data(); c.accounts.putAll(accounts); c.sessions.putAll(sessions); c.tokens.putAll(tokens);
            successors.forEach((k,v) -> c.successors.put(k, new ArrayList<>(v)));
            c.evidence = evidence; c.advances = advances; return c;
        }
        Observation observation() { return new Observation(accounts, sessions, tokens, successors, evidence, advances); }
    }
    private final class Tx implements AuthTransaction {
        final Thread thread = Thread.currentThread();
        final AuthOperationBudget budget;
        Data data;
        boolean locked;
        boolean active = true;
        Tx(AuthOperationBudget budget, Data data) { this.budget = budget; this.data = data; }
        @Override public String securityContextId() { return "fixture-context"; }
        @Override public AuthOperationBudget budget() { return budget; }
        @Override public String toString() { return "AuthTransaction[REDACTED]"; }
    }
    private final class Lease implements AccountIssueLease {
        final Tx tx;
        final SecurityIdentity identity;
        boolean fence = true;
        Lease(Tx tx, SecurityIdentity identity) { this.tx = tx; this.identity = identity; }
        @Override public String toString() { return "AccountIssueLease[REDACTED]"; }
    }
    private final class Proof implements CredentialIssueProof {
        final Thread thread = Thread.currentThread();
        final SecurityIdentity identity;
        final Account verified;
        Tx bound;
        boolean retired, expired;
        Proof(SecurityIdentity identity, Account verified) { this.identity = identity; this.verified = verified; }
        @Override public String toString() { return "CredentialIssueProof[REDACTED]"; }
    }
    private static AuthTransitionException error(AuthTransitionFailure failure) { return new AuthTransitionException(failure); }
    private static void invalid() { throw error(AuthTransitionFailure.INVALID_CAPABILITY); }
    private Tx origin(AuthTransaction tx) {
        if (!(tx instanceof ReferenceTransactionFixture.Tx t) || !transactions.contains(t)
                || current.get() != t || !t.active || t.thread != Thread.currentThread()) invalid();
        return (Tx) tx;
    }
    private Tx tx(AuthTransaction tx) {
        Tx t = origin(tx); t.budget.requireRemaining(); return t;
    }
    private Data data(Tx t) {
        if (t.data == null) {
            try {
                if (!lock.tryLock(t.budget.remaining().toNanos(),TimeUnit.NANOSECONDS))
                    throw error(AuthTransitionFailure.BUDGET_EXHAUSTED);
                t.locked = true; t.budget.requireRemaining();
                // Snapshot is taken AFTER acquiring authority, never at transaction start.
                t.data = durable.copy();
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw error(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
            }
        }
        return t.data;
    }
    private Lease leaseOrigin(AuthTransaction tx, AccountIssueLease handle) {
        Tx t = origin(tx);
        if (!(handle instanceof ReferenceTransactionFixture.Lease l) || !leases.contains(l)) invalid();
        Lease l = (Lease) handle;
        if (l.tx != t) {
            if (defect == Defect.N03) defectHits.incrementAndGet();
            else invalid();
        }
        return l;
    }
    private Lease lease(AuthTransaction tx, AccountIssueLease handle) {
        Lease l = leaseOrigin(tx,handle); origin(tx).budget.requireRemaining();
        if (!l.fence) invalid(); return l;
    }
    private Proof proofOrigin(CredentialIssueProof proof) {
        if (!(proof instanceof ReferenceTransactionFixture.Proof p) || !proofs.contains(p)) invalid();
        Proof p = (Proof) proof;
        if (p.thread != Thread.currentThread() || p.retired
                || (p.bound != null && (p.bound != current.get() || !p.bound.active))) invalid();
        return p;
    }
    private Proof proof(CredentialIssueProof proof) {
        Proof p = proofOrigin(proof);
        if (p.bound != null) p.bound.budget.requireRemaining();
        if (p.expired) { p.retired = true; throw new AuthStateRejectedException(); }
        return p;
    }
    private void point(Boundary point) {
        boundaryHits.incrementAndGet(); hook.accept(point);
        if (failure == point) throw error(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
    }
    @Override public AuthUnitOfWork units() { return new AuthUnitOfWork() {
        @Override public <T> T committed(AuthOperationBudget budget, Function<AuthTransaction,T> transition) {
            if (AMBIENT.get() != null) throw error(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
            Objects.requireNonNull(budget); Objects.requireNonNull(transition); budget.requireRemaining();
            point(Boundary.POOL);
            boolean persisted = false;
            Tx t = null;
            try {
                point(Boundary.LOCK);
                budget.requireRemaining();
                t = new Tx(budget, null); transactions.add(t); current.set(t); AMBIENT.set(t);
                point(Boundary.QUERY); callbacks.incrementAndGet();
                T result = transition.apply(t);
                budget.requireRemaining(); data(t); point(Boundary.FLUSH);
                t.active = false; // COMMITTING: new business calls must already be rejected
                point(Boundary.BEFORE_COMMIT); budget.requireRemaining();
                if (commitMode == CommitMode.ROLLBACK) throw error(AuthTransitionFailure.ROLLBACK_CONFIRMED);
                if (commitMode == CommitMode.UNKNOWN_NOT_DURABLE) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                durable = t.data.copy(); persisted = true; commits.incrementAndGet();
                if (defect == Defect.N06) { publications.incrementAndGet(); defectHits.incrementAndGet(); }
                point(Boundary.AFTER_DURABLE_BEFORE_ACK);
                if (commitMode == CommitMode.UNKNOWN_DURABLE) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                budget.requireRemaining(); point(Boundary.AFTER_ACK);
                returned.incrementAndGet(); return result;
            } catch (RuntimeException | Error problem) {
                if (persisted) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                throw problem;
            } finally {
                if (t != null) {
                    t.active = false;
                    synchronized (proofs) { for (Proof p : proofs) if (p.bound == t) p.retired = true; }
                }
                current.remove(); AMBIENT.remove();
                if (t != null && t.locked) lock.unlock();
            }
        }
    }; }
    @Override public AccountIssueStatePort accounts() { return new AccountIssueStatePort() {
        @Override public AccountIssueLease acquire(AuthTransaction handle, SecurityIdentity identity) {
            Tx t = tx(handle); Account a = data(t).accounts.get(identity);
            if (a == null) throw new AuthStateRejectedException();
            Lease l = new Lease(t, identity); leases.add(l); return l;
        }
        @Override public void requireActive(AuthTransaction tx, AccountIssueLease lease) { lease(tx, lease); }
        @Override public AccountSecuritySnapshot requireCurrent(AuthTransaction handle, AccountIssueLease handleLease) {
            Lease l = lease(handle, handleLease); Account a = tx(handle).data.accounts.get(l.identity);
            if (a == null || !a.admitted()) throw new AuthStateRejectedException();
            return new AccountSecuritySnapshot(l.identity, AdmissionState.ADMITTED, a.revision(), "fixture-principal", Set.of("scope:fixture"));
        }
    }; }
    @Override public CredentialIssueBinding credentials() { return new CredentialIssueBinding() {
        @Override public SecurityIdentity identity(CredentialIssueProof handle) { return proof(handle).identity; }
        @Override public void requireCurrent(AuthTransaction handle, AccountIssueLease handleLease, CredentialIssueProof handleProof) {
            // Validate all provenance/lifecycle first, including proof, before consuming budget.
            Proof p = proofOrigin(handleProof); Lease l = leaseOrigin(handle, handleLease); Tx t = origin(handle);
            if (!p.identity.equals(l.identity)) invalid();
            t.budget.requireRemaining(); if (!l.fence) invalid();
            if (p.expired) { p.retired = true; throw new AuthStateRejectedException(); }
            if (p.bound == null) p.bound = t;
            Account a = t.data.accounts.get(l.identity);
            if (a == null || !a.admitted() || !a.revision().equals(p.verified.revision()) || a.material() != p.verified.material())
                throw new AuthStateRejectedException();
        }
    }; }
    @Override public AccountRevisionWriter revisions() { return (handle, handleLease, cause) -> {
        Lease l = lease(handle, handleLease); Tx t = tx(handle); Objects.requireNonNull(cause);
        point(Boundary.BEFORE_REVISION); Account a = t.data.accounts.get(l.identity);
        SecurityRevision next = revision(); t.data.accounts.put(l.identity, new Account(next, a.admitted(), a.material()));
        t.data.advances++; point(Boundary.AFTER_REVISION); return next;
    }; }
    @Override public AtomicRefreshSessionStore store() { return new AtomicRefreshSessionStore() {
        @Override public Optional<RefreshOwner> locateOwner(RefreshDigest digest, AuthOperationBudget budget) {
            budget.requireRemaining(); Objects.requireNonNull(digest);
            RefreshTokenView v = durable.tokens.get(digest); return v == null ? Optional.empty() : Optional.of(v.owner());
        }
        @Override public Optional<RefreshTokenView> inspect(AuthTransaction handle, AccountIssueLease handleLease, RefreshDigest digest) {
            Lease l = lease(handle, handleLease); RefreshTokenView v = tx(handle).data.tokens.get(digest);
            return v == null || !v.owner().identity().equals(l.identity) ? Optional.empty() : Optional.of(v);
        }
        @Override public SessionId create(AuthTransaction handle, AccountIssueLease handleLease, NewRefreshSession input) {
            Lease l = lease(handle, handleLease); Tx t = tx(handle);
            var snapshot = accounts().requireCurrent(handle, handleLease);
            point(Boundary.BEFORE_CREATE);
            if (t.data.tokens.containsKey(input.digest())) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
            SessionId id = new SessionId("fixture-" + sequence.incrementAndGet());
            if (t.data.sessions.containsKey(id)) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
            t.data.sessions.put(id, new Session(l.identity, false, Optional.empty()));
            t.data.tokens.put(input.digest(), new RefreshTokenView(new RefreshOwner(l.identity, id), snapshot.revision(),
                    RefreshTokenState.ACTIVE, input.expiresAt(), Optional.empty(), Optional.empty(), false, false));
            point(Boundary.AFTER_CREATE); return id;
        }
        @Override public ConsumeResult consumeAndCreate(AuthTransaction handle, AccountIssueLease handleLease, RotationCommand command) {
            Lease l = lease(handle, handleLease); Tx t = tx(handle);
            RefreshTokenView old = t.data.tokens.get(command.current()); Account a = t.data.accounts.get(l.identity);
            if (old == null || !old.owner().identity().equals(l.identity) || !a.admitted()
                    || !old.revision().equals(a.revision()) || !old.expiresAt().isAfter(command.now())) return ConsumeResult.NOT_CURRENT;
            if (old.sessionClosed() && defect == Defect.N04) {
                defectHits.incrementAndGet();
                t.data.sessions.put(old.owner().sessionId(), new Session(l.identity, false, Optional.empty()));
                old = new RefreshTokenView(old.owner(), old.revision(), RefreshTokenState.ACTIVE, old.expiresAt(), Optional.empty(), Optional.empty(), false, false);
            }
            if (old.sessionClosed()) return ConsumeResult.NOT_CURRENT;
            if (old.state() != RefreshTokenState.ACTIVE) {
                if (defect == Defect.N01 && old.state() == RefreshTokenState.ROTATED) defectHits.incrementAndGet();
                else return ConsumeResult.NOT_CURRENT;
            }
            if (t.data.tokens.containsKey(command.successor())) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
            point(Boundary.BEFORE_CONSUME);
            RefreshTokenView consumed = new RefreshTokenView(old.owner(), old.revision(), RefreshTokenState.ROTATED,
                    old.expiresAt(), Optional.of(command.now()), Optional.empty(), false, false);
            t.data.tokens.put(command.current(), consumed);
            if (defect == Defect.N02_ROTATION) {
                Data partial = durable.copy(); partial.tokens.put(command.current(), consumed); durable = partial;
                defectHits.incrementAndGet();
            }
            point(Boundary.AFTER_CONSUME); point(Boundary.BEFORE_INSERT);
            t.data.tokens.put(command.successor(), new RefreshTokenView(old.owner(), old.revision(), RefreshTokenState.ACTIVE,
                    command.successorExpiresAt(), Optional.empty(), Optional.empty(), false, false));
            point(Boundary.AFTER_INSERT); point(Boundary.BEFORE_LINK);
            t.data.successors.computeIfAbsent(command.current(), k -> new ArrayList<>()).add(command.successor());
            point(Boundary.AFTER_LINK); return ConsumeResult.ROTATED;
        }
        @Override public boolean recordReplayOnce(AuthTransaction handle, AccountIssueLease handleLease, RefreshDigest digest, Instant now) {
            Lease l = lease(handle, handleLease); Tx t = tx(handle); Objects.requireNonNull(now);
            RefreshTokenView v = t.data.tokens.get(digest);
            if (v == null || !v.owner().identity().equals(l.identity) || v.state() != RefreshTokenState.ROTATED)
                throw new AuthStateRejectedException();
            if (v.replayRecorded()) {
                if (defect == Defect.N05) defectHits.incrementAndGet();
                else return false;
            }
            point(Boundary.BEFORE_MARKER);
            RefreshTokenView marked = view(v, v.state(), v.rotatedAt(), v.closeReason(), v.sessionClosed(), true);
            t.data.tokens.put(digest, marked);
            if (defect == Defect.N02_REPLAY) {
                Data partial = durable.copy(); partial.tokens.put(digest, marked); durable = partial; defectHits.incrementAndGet();
            }
            point(Boundary.AFTER_MARKER); return true;
        }
        @Override public void revokeAll(AuthTransaction tx, AccountIssueLease handleLease, SessionCloseReason reason, Instant now) {
            Lease l = lease(tx, handleLease); Tx t = tx(tx);
            for (var e : new ArrayList<>(t.data.sessions.entrySet())) if (e.getValue().owner().equals(l.identity))
                closeSession(t, e.getKey(), reason, now);
        }
        @Override public boolean revokeOwnedSession(AuthTransaction tx, AccountIssueLease handleLease, SessionId id, SessionCloseReason reason, Instant now) {
            Lease l = lease(tx, handleLease); Tx t = tx(tx); Session s = t.data.sessions.get(id);
            if (s == null || !s.owner().equals(l.identity)) return false;
            closeSession(t, id, reason, now); return true;
        }
    }; }
    private void closeSession(Tx t, SessionId id, SessionCloseReason reason, Instant now) {
        Objects.requireNonNull(reason); Objects.requireNonNull(now); point(Boundary.BEFORE_CLOSE);
        Session s = t.data.sessions.get(id);
        if (!s.closed()) t.data.sessions.put(id, new Session(s.owner(), true, Optional.of(reason)));
        for (var e : new ArrayList<>(t.data.tokens.entrySet())) {
            RefreshTokenView v = e.getValue(); if (!v.owner().sessionId().equals(id)) continue;
            if (defect == Defect.N07 && v.state() == RefreshTokenState.ROTATED) {
                t.data.tokens.put(e.getKey(), view(v, RefreshTokenState.REVOKED, Optional.empty(), Optional.of(reason), true, false));
                defectHits.incrementAndGet();
            } else if (v.state() == RefreshTokenState.ACTIVE)
                t.data.tokens.put(e.getKey(), view(v, RefreshTokenState.REVOKED, Optional.empty(), Optional.of(reason), true, false));
            else t.data.tokens.put(e.getKey(), view(v, v.state(), v.rotatedAt(), v.closeReason(), true, v.replayRecorded()));
        }
        point(Boundary.AFTER_CLOSE);
    }
    private static RefreshTokenView view(RefreshTokenView v, RefreshTokenState state, Optional<Instant> rotated,
                                         Optional<SessionCloseReason> reason, boolean closed, boolean replay) {
        return new RefreshTokenView(v.owner(), v.revision(), state, v.expiresAt(), rotated, reason, closed, replay);
    }
    @Override public Budget budget() { return new Budget() {
        private final long started = System.nanoTime();
        private final AtomicLong artificial = new AtomicLong();
        @Override public Duration remaining() {
            long nanos = Duration.ofSeconds(10).toNanos() - (System.nanoTime() - started) - artificial.get();
            if (nanos <= 0) throw error(AuthTransitionFailure.BUDGET_EXHAUSTED);
            return Duration.ofNanos(nanos);
        }
        @Override public void requireRemaining() { remaining(); }
        @Override public void elapse(Duration elapsed) {
            if (elapsed.isNegative()) throw new IllegalArgumentException("Invalid synthetic elapsed time");
            artificial.addAndGet(elapsed.toNanos());
        }
    }; }
    @Override public CredentialIssueProof authenticate(SecurityIdentity id) {
        Account account = durable.accounts.get(id); if (account == null || !account.admitted()) throw new AuthStateRejectedException();
        Proof p = new Proof(id, account); proofs.add(p); return p;
    }
    @Override public void expire(CredentialIssueProof p) { proof(p).expired = true; }
    @Override public void invalidateFence(AccountIssueLease l) {
        if (!(l instanceof ReferenceTransactionFixture.Lease) || !leases.contains(l)) invalid();
        ((Lease)l).fence = false;
    }
    @Override public void changeAccount(AuthTransaction tx, AccountIssueLease handleLease, boolean admitted, boolean material) {
        Lease l = lease(tx, handleLease); Tx t = tx(tx); Account a = t.data.accounts.get(l.identity);
        t.data.accounts.put(l.identity, new Account(a.revision(), admitted, a.material() + (material ? 1 : 0)));
        revisions().advance(tx, handleLease, material ? AccountInvalidationCause.CREDENTIALS_CHANGED : AccountInvalidationCause.ACCOUNT_DISABLED);
    }
    @Override public void corrupt(AuthTransaction tx, AccountIssueLease l, Corruption corruption, RefreshDigest digest) {
        lease(tx,l); Tx t = tx(tx); Objects.requireNonNull(corruption); Objects.requireNonNull(digest);
        Data candidate = t.data.copy(); RefreshTokenView v = candidate.tokens.get(digest);
        if (v == null) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
        switch (corruption) {
            case DUPLICATE_DIGEST -> insertUnique(candidate.tokens,digest,v);
            case DUPLICATE_SESSION -> insertUnique(candidate.sessions,v.owner().sessionId(),candidate.sessions.get(v.owner().sessionId()));
            case BRANCH -> candidate.successors.computeIfAbsent(digest,k->new ArrayList<>()).add(digest);
            case CYCLE -> {
                RefreshDigest successor = candidate.successors.get(digest).get(0);
                candidate.successors.put(successor,new ArrayList<>(List.of(digest)));
            }
            case CHANGE_OWNER -> candidate.tokens.put(digest,new RefreshTokenView(new RefreshOwner(BOB,v.owner().sessionId()),v.revision(),
                    v.state(),v.expiresAt(),v.rotatedAt(),v.closeReason(),v.sessionClosed(),v.replayRecorded()));
            case LOST_ID -> candidate.sessions.remove(v.owner().sessionId());
            case STALE_SAVE -> candidate.tokens.put(digest,view(v,RefreshTokenState.ACTIVE,Optional.empty(),Optional.empty(),false,false));
        }
        validateGraph(t.data,candidate);
        // A successful candidate would be installed, so a missing guard is observable by the TCK.
        t.data.tokens.clear(); t.data.tokens.putAll(candidate.tokens);
        t.data.sessions.clear(); t.data.sessions.putAll(candidate.sessions);
        t.data.successors.clear(); t.data.successors.putAll(candidate.successors);
    }
    private static <K,V> void insertUnique(Map<K,V> rows, K key, V value) {
        if (rows.putIfAbsent(key,value) != null) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
    }
    private static void validateGraph(Data previous, Data candidate) {
        for (var e : candidate.tokens.entrySet()) {
            RefreshTokenView v = e.getValue(), old = previous.tokens.get(e.getKey());
            Session s = candidate.sessions.get(v.owner().sessionId());
            if (s == null || !s.owner().equals(v.owner().identity()) || (old != null
                    && (!old.owner().equals(v.owner()) || (old.state() != RefreshTokenState.ACTIVE && old.state() != v.state())
                    || (old.sessionClosed() && !v.sessionClosed()) || (old.replayRecorded() && !v.replayRecorded()))))
                throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
        }
        for (var e : candidate.successors.entrySet()) {
            if (e.getValue().size() != 1) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
            Set<RefreshDigest> path = new HashSet<>(); RefreshDigest node = e.getKey();
            while (candidate.successors.containsKey(node)) {
                if (!path.add(node)) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
                RefreshTokenView parent = candidate.tokens.get(node);
                List<RefreshDigest> children = candidate.successors.get(node);
                if (children.size()!=1 || parent == null || parent.state()!=RefreshTokenState.ROTATED)
                    throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
                node = children.get(0); RefreshTokenView child = candidate.tokens.get(node);
                if (child == null || !parent.owner().equals(child.owner())) throw error(AuthTransitionFailure.INTEGRITY_FAILURE);
            }
        }
    }
    @Override public void materializeExpired(AuthTransaction tx, AccountIssueLease l, RefreshDigest digest, Instant now) {
        lease(tx,l); Tx t = tx(tx); RefreshTokenView v = t.data.tokens.get(digest);
        if (v != null && v.state() == RefreshTokenState.ACTIVE && !v.expiresAt().isAfter(now))
            t.data.tokens.put(digest, view(v, RefreshTokenState.EXPIRED, Optional.empty(), Optional.empty(), v.sessionClosed(), false));
    }
    @Override public void mandatoryEvidence(AuthTransaction tx) {
        Tx t = tx(tx); data(t); point(Boundary.BEFORE_EVIDENCE); t.data.evidence++; point(Boundary.AFTER_EVIDENCE);
    }
    @Override public void sign(AuthTransaction tx) { tx(tx); point(Boundary.SIGN); }
    @Override public void publish() { publications.incrementAndGet(); }
    @Override public void ambient(Runnable work) {
        if (AMBIENT.get() != null) throw error(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
        AMBIENT.set(this); try { work.run(); } finally { AMBIENT.remove(); }
    }
    @Override public void hook(Consumer<Boundary> hook) { this.hook = Objects.requireNonNull(hook); }
    @Override public void failAt(Boundary boundary) { failure = boundary; }
    @Override public void commitMode(CommitMode mode) { commitMode = Objects.requireNonNull(mode); }
    @Override public Observation observe() { return durable.observation(); }
    @Override public Counts counts() { return new Counts(callbacks.get(), commits.get(), publications.get(), returned.get(), defectHits.get(), boundaryHits.get()); }
    @Override public void close() {
        if (lock.isLocked() || current.get() != null) throw new IllegalStateException("Fixture still active");
        transactions.clear(); leases.clear(); proofs.clear(); hook = p -> {}; failure = null;
    }
}
