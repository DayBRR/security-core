package com.davidrr.security.contract.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.jwt.authoritative.*;
import com.davidrr.security.jwt.issuance.*;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.SecureRandom;
import java.time.*;
import java.util.*;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.*;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.*;

/** Independent synthetic authority, following the 04A source TCK model. Does NOT wrap/expire the
 * private proofs of ReferenceTransactionFixture. Its real registry controls every exposed proof.
 * One immutable committed aggregate includes lifetime AND evidence, with copy-on-commit rollback.
 * The global test lock is stronger than account order, not proof of backend scalability/isolation.
 * Rotation/replay are intentionally unavailable in this LOGIN fixture; no III implementation.
 */
public final class ReferenceCoordinatorFixture<C> implements CoordinatorFixture<C> {
    public record Configuration(String context, String namespace, String subject, String scheme,
            Optional<String> kid, Duration timeout, Duration refreshTtl, Duration maximum,
            Duration replayWindow, Duration margin, Duration accessTtl, String issuer, String audience) {}

    private static final ThreadLocal<Object> AMBIENT = new ThreadLocal<>();
    private final ThreadLocal<Tx> current = new ThreadLocal<>();
    private final ReentrantLock lock = new ReentrantLock(true);
    private final Object proofLock = new Object();
    private final Set<Proof> registry = Collections.newSetFromMap(new IdentityHashMap<>());
    private final Set<Tx> transactions = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final Set<Lease> leases = Collections.synchronizedSet(Collections.newSetFromMap(new IdentityHashMap<>()));
    private final AtomicLong sequence = new AtomicLong(), ticks = new AtomicLong();
    private final C good, bad;
    private final Configuration configuration;
    private final SecurityIdentity identity;
    private volatile Observation durable;
    private volatile Instant wall = Instant.parse("2030-01-01T00:00:00Z");
    private volatile RuntimeException clockFailure;
    private Consumer<Boundary> hook = point -> {};
    private Boundary failure;
    private CommitMode mode = CommitMode.CONFIRMED;
    private Defect defect = Defect.NONE;
    private Function<C, AuthenticationOutcome> driver;
    private Proof captured;
    private Attempt attempt;
    private volatile boolean ambientActive, unitActive, returned;
    private final AtomicInteger callbacks = new AtomicInteger(), commits = new AtomicInteger(), returns = new AtomicInteger(),
            signatures = new AtomicInteger(), generates = new AtomicInteger(), closes = new AtomicInteger(), hits = new AtomicInteger();
    private final DeliveryLedger delivery = new DeliveryLedger();
    private final Map<Optional<String>, SecretKeySpec> keys = new HashMap<>();
    private final AccessTokenIssuePolicy issuePolicy;
    private final List<byte[]> randomBuffers = new ArrayList<>();

    // Test-only injection points; not API of the product JAR.
    public AuthenticationPolicy policy;
    public LoginCredentialVerifier<C> verifier;
    public CredentialIssueBinding binding;
    public AccountIssueStatePort accounts;
    public AtomicRefreshSessionStore store;
    public BoundedRefreshSessionStore bounded;
    public AccessTokenIssuer issuer;
    public RefreshSecrets secrets;
    public AuthenticationEvidence evidence;
    public AuthenticationObserver observer = (status, elapsed) -> {};
    public UnaryOperator<RefreshTokenView> tokenTransform = value -> value;
    public UnaryOperator<SessionLifetimeView> lifetimeTransform = value -> value;

    public ReferenceCoordinatorFixture(Configuration config, C good, C bad) {
        configuration = Objects.requireNonNull(config); this.good = good; this.bad = bad;
        identity = new SecurityIdentity(config.namespace(), config.subject());
        policy = new AuthenticationPolicy(config.context(), config.timeout(), config.refreshTtl(), config.maximum(),
                config.replayWindow(), config.margin(), AuthenticationPolicy.ReplayPolicy.ACCOUNT);
        durable = new Observation(Map.of(identity, new Account(nextRevision(), true, 1)), Map.of(), Map.of(), List.of());
        accounts = new Accounts(); binding = new Binding(); store = new Store(); bounded = new Bounded();
        verifier = this::verify;
        evidence = (tx, lease, event) -> {
            Lease l = lease(tx, lease); Tx t = tx(tx); point(Boundary.BEFORE_EVIDENCE);
            if (event != AuthenticationEvidence.Event.LOGIN_PREPARED || !l.identity.equals(identity)) integrity();
            if (defect == Defect.EVIDENCE_NO_OP) { hits.incrementAndGet(); return; }
            t.data.evidence.add(event); point(Boundary.AFTER_EVIDENCE);
        };
        // Synthetic signing material stays in memory; no key bytes or JWTs in evidence files.
        byte[] bytes = new byte[48]; Arrays.fill(bytes, (byte) (config.context().hashCode() | 1));
        SecretKeySpec key = new SecretKeySpec(bytes, "HmacSHA256"); Arrays.fill(bytes, (byte) 0);
        keys.put(config.kid(), key);
        issuePolicy = new AccessTokenIssuePolicy(new JwtVerificationPolicy(config.context(), config.issuer(),
                Set.of(config.audience()), Set.of("HS256"), Duration.ZERO, Duration.ofDays(1),
                new JwtReadLimits(8192, 1024, 4096, 8, 256, 64, 1024, 20)),
                config.audience(), Set.of(config.namespace()), Set.of(config.scheme()), config.accessTtl());
        StrictAccessTokenIssuer strict = new StrictAccessTokenIssuer(issuePolicy, accounts, binding, store,
                budget -> new SigningMaterial(config.context(), config.kid(), key), clock(), new SampleRandom());
        issuer = new AccessTokenIssuer() {
            @Override public PreparedAccessToken prepareLogin(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof) {
                PreparedAccessToken token = strict.prepareLogin(tx, lease, proof); signatures.incrementAndGet();
                if (defect == Defect.EARLY_PUBLICATION) { hits.incrementAndGet(); delivery.publish(token); }
                point(Boundary.AFTER_SIGN); return token;
            }
            @Override public PreparedAccessToken prepareRefresh(AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest) {
                throw new AssertionError("III refresh issuance reached");
            }
        };
        SecureRandomRefreshSecrets concrete = new SecureRandomRefreshSecrets(config.context(), new SampleRandom());
        secrets = new RefreshSecrets() {
            @Override public Secret generate(AuthOperationBudget budget) { generates.incrementAndGet(); return concrete.generate(budget); }
            @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) { return concrete.digest(input, budget); }
        };
    }

    private SecurityRevision nextRevision() {
        long n = sequence.incrementAndGet();
        if (configuration.scheme().equals("counter-v1")) return new SecurityRevision("counter-v1", Long.toString(n));
        byte[] value = ByteBuffer.allocate(32).putLong(n).array();
        return new SecurityRevision("generation-v1", Base64.getUrlEncoder().withoutPadding().encodeToString(value));
    }
    private final class SampleRandom extends SecureRandom {
        @Override public void nextBytes(byte[] bytes) {
            randomBuffers.add(bytes);
            long sample = sequence.incrementAndGet();
            for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) (sample + i);
        }
    }
    private static final class Data {
        final Map<SecurityIdentity, Account> accounts;
        final Map<SessionId, SessionLifetimeView> lifetimes;
        final Map<RefreshDigest, RefreshTokenView> tokens;
        final List<AuthenticationEvidence.Event> evidence;
        Data(Observation previous) {
            accounts = new HashMap<>(previous.accounts()); lifetimes = new HashMap<>(previous.lifetimes());
            tokens = new HashMap<>(previous.tokens()); evidence = new ArrayList<>(previous.evidence());
        }
        Observation snapshot() { return new Observation(accounts, lifetimes, tokens, evidence); }
    }
    private final class Tx implements AuthTransaction {
        final Thread owner = Thread.currentThread();
        final AuthOperationBudget budget;
        boolean active = true, locked;
        Data data;
        Tx(AuthOperationBudget budget) { this.budget = budget; }
        @Override public String securityContextId() { return configuration.context(); }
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
    private enum ProofState { AVAILABLE, BOUND, RETIRED }
    private final class Proof implements CredentialIssueProof {
        final Thread owner = Thread.currentThread();
        final Account verified;
        ProofState state = ProofState.AVAILABLE;
        Tx bound;
        boolean expired;
        Proof(Account verified) { this.verified = verified; }
        @Override public String toString() { return "CredentialIssueProof[REDACTED]"; }
    }
    private final class Attempt implements LoginCredentialVerifier.Attempt {
        final Proof proof;
        boolean wrapperClosed;
        Attempt(Proof proof) { this.proof = proof; }
        @Override public CredentialIssueProof proof() {
            synchronized (proofLock) {
                if (wrapperClosed) throw new IllegalStateException("Attempt closed");
                proofOrigin(proof); return proof;
            }
        }
        @Override public void close() {
            synchronized (proofLock) {
                closes.incrementAndGet();
                if (defect == Defect.CLOSE_NO_OP) { hits.incrementAndGet(); return; }
                wrapperClosed = true;
                if (defect == Defect.CLOSE_WRAPPER_ONLY) { hits.incrementAndGet(); return; }
                proof.state = ProofState.RETIRED;
            }
        }
    }
    private LoginCredentialVerifier.Attempt verify(C input, AuthOperationBudget budget) {
        budget.requireRemaining();
        Account account = durable.accounts().get(identity);
        if (!Objects.equals(input, good) || account == null || !account.admitted()) throw new AuthStateRejectedException();
        Attempt owned;
        synchronized (proofLock) {
            captured = new Proof(account); registry.add(captured); owned = new Attempt(captured); attempt = owned;
        }
        try { point(Boundary.VERIFIED); budget.requireRemaining(); return owned; }
        catch (RuntimeException | Error problem) { owned.close(); throw problem; }
    }
    @SuppressWarnings("unchecked")
    private Proof proofOrigin(CredentialIssueProof input) {
        if (!(input instanceof ReferenceCoordinatorFixture<?>.Proof)) invalid();
        Proof proof = (Proof) input;
        if (!registry.contains(proof) || proof.owner != Thread.currentThread() || proof.state == ProofState.RETIRED
                || (proof.bound != null && (proof.bound != current.get() || !proof.bound.active))) invalid();
        return proof;
    }
    @SuppressWarnings("unchecked")
    private Tx origin(AuthTransaction input) {
        if (!(input instanceof ReferenceCoordinatorFixture<?>.Tx)) invalid();
        Tx t = (Tx) input;
        if (!transactions.contains(t) || t != current.get() || !t.active || t.owner != Thread.currentThread()) invalid();
        return t;
    }
    private Tx tx(AuthTransaction input) { Tx t = origin(input); t.budget.requireRemaining(); return t; }
    @SuppressWarnings("unchecked")
    private Lease leaseOrigin(AuthTransaction input, AccountIssueLease handle) {
        Tx t = origin(input);
        if (!(handle instanceof ReferenceCoordinatorFixture<?>.Lease)) invalid();
        Lease l = (Lease) handle;
        if (!leases.contains(l) || l.tx != t) invalid();
        return l;
    }
    private Lease lease(AuthTransaction input, AccountIssueLease handle) {
        Lease l = leaseOrigin(input, handle); l.tx.budget.requireRemaining(); if (!l.fence) invalid(); return l;
    }
    private Data data(Tx t) {
        if (t.data == null) {
            try {
                if (!lock.tryLock(t.budget.remaining().toNanos(), TimeUnit.NANOSECONDS))
                    throw error(AuthTransitionFailure.BUDGET_EXHAUSTED);
                t.locked = true; t.budget.requireRemaining(); t.data = new Data(durable);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt(); throw error(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
            }
        }
        return t.data;
    }
    private final class Accounts implements AccountIssueStatePort {
        @Override public AccountIssueLease acquire(AuthTransaction input, SecurityIdentity id) {
            Tx t = tx(input); point(Boundary.ACQUIRE);
            if (!data(t).accounts.containsKey(id)) throw new AuthStateRejectedException();
            Lease l = new Lease(t, id); leases.add(l); return l;
        }
        @Override public void requireActive(AuthTransaction tx, AccountIssueLease lease) { lease(tx, lease); }
        @Override public AccountSecuritySnapshot requireCurrent(AuthTransaction input, AccountIssueLease handle) {
            Lease l = lease(input, handle); Account account = tx(input).data.accounts.get(l.identity);
            if (account == null || !account.admitted()) throw new AuthStateRejectedException();
            return new AccountSecuritySnapshot(l.identity, AdmissionState.ADMITTED, account.revision(), "synthetic-principal", Set.of("scope:fixture"));
        }
    }
    private final class Binding implements CredentialIssueBinding {
        @Override public SecurityIdentity identity(CredentialIssueProof input) {
            synchronized (proofLock) {
                Proof p = proofOrigin(input);
                if (p.bound != null) p.bound.budget.requireRemaining();
                if (p.expired) { p.state = ProofState.RETIRED; throw new AuthStateRejectedException(); }
            }
            point(Boundary.IDENTITY); return identity;
        }
        @Override public void requireCurrent(AuthTransaction input, AccountIssueLease handle, CredentialIssueProof proof) {
            synchronized (proofLock) {
                Proof p = proofOrigin(proof); Lease l = leaseOrigin(input, handle); Tx t = origin(input);
                if (!l.identity.equals(identity)) invalid();
                t.budget.requireRemaining(); if (!l.fence) invalid();
                if (p.expired) { p.state = ProofState.RETIRED; throw new AuthStateRejectedException(); }
                if (p.bound == null) { p.bound = t; p.state = ProofState.BOUND; }
                Account account = t.data.accounts.get(l.identity);
                if (account == null || !account.admitted() || !account.revision().equals(p.verified.revision())
                        || account.material() != p.verified.material()) throw new AuthStateRejectedException();
            }
            point(Boundary.AFTER_BIND);
        }
    }
    @Override public AuthUnitOfWork units() { return new AuthUnitOfWork() {
        @Override public <T> T committed(AuthOperationBudget budget, Function<AuthTransaction,T> callback) {
            if (AMBIENT.get() != null) throw error(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
            budget.requireRemaining(); point(Boundary.POOL);
            Tx t = new Tx(budget); transactions.add(t); current.set(t); AMBIENT.set(t);
            unitActive = true; returned = false; boolean persisted = false;
            try {
                callbacks.incrementAndGet(); T result = callback.apply(t);
                budget.requireRemaining(); data(t); t.active = false;
                point(Boundary.BEFORE_COMMIT); budget.requireRemaining();
                if (mode == CommitMode.ROLLBACK) throw error(AuthTransitionFailure.ROLLBACK_CONFIRMED);
                if (mode == CommitMode.UNKNOWN_NOT_DURABLE) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                durable = t.data.snapshot(); persisted = true; commits.incrementAndGet();
                point(Boundary.AFTER_DURABLE_BEFORE_ACK);
                if (mode == CommitMode.UNKNOWN_DURABLE) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                budget.requireRemaining();
                // Post-ACK injected RuntimeExceptions are deferred to the next local Clock check,
                // so a known ACK is never represented by a UoW exception suggesting UNKNOWN.
                try { point(Boundary.AFTER_ACK); } catch (RuntimeException afterAck) { clockFailure = afterAck; }
                returns.incrementAndGet(); returned = true; return result;
            } catch (RuntimeException problem) {
                if (persisted || mode == CommitMode.UNKNOWN_NOT_DURABLE) throw error(AuthTransitionFailure.COMMIT_UNKNOWN);
                throw problem;
            } finally {
                t.active = false;
                synchronized (proofLock) {
                    for (Proof p : registry) if (p.bound == t) {
                        p.state = ProofState.RETIRED;
                        if (defect == Defect.RESURRECT_ROLLBACK && mode == CommitMode.ROLLBACK) {
                            hits.incrementAndGet(); p.state = ProofState.AVAILABLE; p.bound = null;
                        }
                    }
                }
                unitActive = false; current.remove(); AMBIENT.remove(); if (t.locked) lock.unlock();
            }
        }
    }; }
    private final class Store implements AtomicRefreshSessionStore {
        @Override public Optional<RefreshOwner> locateOwner(RefreshDigest digest, AuthOperationBudget budget) {
            throw new AssertionError("III locate reached");
        }
        @Override public Optional<RefreshTokenView> inspect(AuthTransaction tx, AccountIssueLease handle, RefreshDigest digest) {
            Lease l = lease(tx, handle); RefreshTokenView token = tx(tx).data.tokens.get(digest);
            return token == null || !token.owner().identity().equals(l.identity) ? Optional.empty() : Optional.ofNullable(tokenTransform.apply(token));
        }
        @Override public SessionId create(AuthTransaction tx, AccountIssueLease lease, NewRefreshSession input) { throw new AssertionError("Legacy create reached"); }
        @Override public ConsumeResult consumeAndCreate(AuthTransaction tx, AccountIssueLease lease, RotationCommand command) { throw new AssertionError("III consume reached"); }
        @Override public boolean recordReplayOnce(AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest, Instant now) { throw new AssertionError("III replay reached"); }
        @Override public void revokeAll(AuthTransaction tx, AccountIssueLease lease, SessionCloseReason reason, Instant now) { throw new AssertionError("III revoke reached"); }
        @Override public boolean revokeOwnedSession(AuthTransaction tx, AccountIssueLease lease, SessionId session, SessionCloseReason reason, Instant now) { throw new AssertionError("Revocation reached"); }
    }
    private final class Bounded implements BoundedRefreshSessionStore {
        @Override public SessionId createBounded(AuthTransaction tx, AccountIssueLease handle, NewRefreshSession initial, Instant absolute) {
            Lease l = lease(tx, handle); Tx t = tx(tx); AccountSecuritySnapshot account = accounts.requireCurrent(tx, handle);
            point(Boundary.BEFORE_CREATE);
            if (initial == null || absolute == null || initial.expiresAt().isAfter(absolute)) integrity();
            if (t.data.tokens.containsKey(initial.digest())) integrity();
            SessionId id = new SessionId("synthetic-" + sequence.incrementAndGet());
            var owner = new RefreshOwner(l.identity, id);
            if (t.data.lifetimes.putIfAbsent(id, new SessionLifetimeView(owner, initial.createdAt(), absolute)) != null) integrity();
            t.data.tokens.put(initial.digest(), new RefreshTokenView(owner, account.revision(), RefreshTokenState.ACTIVE,
                    initial.expiresAt(), Optional.empty(), Optional.empty(), false, false));
            point(Boundary.AFTER_CREATE); return id;
        }
        @Override public Optional<SessionLifetimeView> inspectLifetime(AuthTransaction tx, AccountIssueLease handle, RefreshDigest digest) {
            Lease l = lease(tx, handle); Tx t = tx(tx); RefreshTokenView token = t.data.tokens.get(digest);
            if (token == null || !token.owner().identity().equals(l.identity)) return Optional.empty();
            SessionLifetimeView lifetime = t.data.lifetimes.get(token.owner().sessionId());
            if (lifetime == null) integrity();
            return Optional.ofNullable(lifetimeTransform.apply(lifetime));
        }
        @Override public ConsumeResult consumeAndCreateBounded(AuthTransaction tx, AccountIssueLease lease, RotationCommand command) {
            throw new AssertionError("III bounded rotation reached");
        }
    }
    private final class DeliveryLedger {
        private final AtomicInteger early = new AtomicInteger(), delivered = new AtomicInteger();
        void publish(Object result) {
            if (unitActive || !returned) { early.incrementAndGet(); throw new AssertionError("[C20] publication before ACK return"); }
            if (!(result instanceof AuthenticationOutcome outcome) || outcome.status() != AuthenticationOutcome.Status.AUTHORIZED)
                throw new AssertionError("[C26] only authorized complete pair may be delivered");
            var pair = outcome.credentials().orElseThrow(); pair.accessToken();
            char[] copy = pair.refreshToken();
            try { if (copy.length != 43) throw new AssertionError("[C26] partial refresh"); delivered.incrementAndGet(); }
            finally { Arrays.fill(copy, '\0'); }
        }
    }
    private void point(Boundary point) {
        hook.accept(point); if (failure == point) throw error(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
    }
    private static AuthTransitionException error(AuthTransitionFailure failure) { return new AuthTransitionException(failure); }
    private static void invalid() { throw error(AuthTransitionFailure.INVALID_CAPABILITY); }
    private static void integrity() { throw error(AuthTransitionFailure.INTEGRITY_FAILURE); }

    public AuthoritativeAccessTokenVerifier reader() {
        return new AuthoritativeAccessTokenVerifier(new JwtCryptographicVerifier(issuePolicy.verification(), (id, alg) -> keys.get(id), clock()),
                new StrictIdentityClaimsCodec(configuration.context(), Set.of(configuration.scheme())),
                new AccountSecurityGate((id, timeout) -> Optional.ofNullable(durable.accounts().get(id)).map(a ->
                        new AccountSecuritySnapshot(id, a.admitted() ? AdmissionState.ADMITTED : AdmissionState.NOT_ADMITTED,
                                a.revision(), "synthetic-principal", Set.of("scope:fixture"))),
                        new AccountSecurityPolicy(configuration.context(), Set.of(configuration.namespace()), Duration.ofSeconds(1))), clock());
    }
    /** Real issuer with deliberately incoherent wall time, for composition-negative tests. */
    public AccessTokenIssuer issuerAt(Instant instant) {
        return new StrictAccessTokenIssuer(issuePolicy, accounts, binding, store,
                budget -> new SigningMaterial(configuration.context(), configuration.kid(), keys.get(configuration.kid())),
                Clock.fixed(instant, ZoneOffset.UTC), new SampleRandom());
    }
    public void time(Instant now) { wall = now; }
    public void clockFailure(RuntimeException failure) { clockFailure = failure; }
    @SuppressWarnings("unchecked")
    public void fence(AccountIssueLease handle) { ((Lease) handle).fence = false; }
    public boolean randomBuffersCleared() { return randomBuffers.stream().allMatch(b -> Arrays.equals(b, new byte[b.length])); }
    @Override public C good() { return good; }
    @Override public C bad() { return bad; }
    @Override public SecurityIdentity identity() { return identity; }
    @Override public AuthenticationPolicy policy() { return policy; }
    @Override public LoginCredentialVerifier<C> verifier() { return verifier; }
    @Override public CredentialIssueBinding binding() { return binding; }
    @Override public AccountIssueStatePort accounts() { return accounts; }
    @Override public AtomicRefreshSessionStore store() { return store; }
    @Override public BoundedRefreshSessionStore bounded() { return bounded; }
    @Override public AccountRevisionWriter revisions() { return (tx, lease, cause) -> { throw new AssertionError("Revision write reached in login"); }; }
    @Override public AccessTokenIssuer issuer() { return issuer; }
    @Override public RefreshSecrets secrets() { return secrets; }
    @Override public AuthenticationEvidence evidence() { return evidence; }
    @Override public AuthenticationObserver observer() { return observer; }
    @Override public Clock clock() { return new Clock() {
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return this; }
        @Override public Instant instant() { if (clockFailure != null) throw clockFailure; return wall; }
    }; }
    @Override public LongSupplier nanos() { return ticks::get; }
    @Override public AuthOperationBudget directBudget() { return new AuthOperationBudget() {
        @Override public Duration remaining() { return configuration.timeout(); }
        @Override public void requireRemaining() {}
    }; }
    @Override public void driver(Function<C, AuthenticationOutcome> login) { driver = Objects.requireNonNull(login); }
    @Override public AuthenticationOutcome login(C credentials) { return Objects.requireNonNull(driver).apply(credentials); }
    @Override public Observation observe() { return durable; }
    @Override public Counts counts() { return new Counts(callbacks.get(), commits.get(), returns.get(), signatures.get(), generates.get(),
            closes.get(), delivery.early.get(), delivery.delivered.get(), hits.get()); }
    @Override public void publish(Object result) { delivery.publish(result); }
    @Override public void hook(Consumer<Boundary> hook) { this.hook = Objects.requireNonNull(hook); }
    @Override public void failAt(Boundary boundary) { failure = boundary; }
    @Override public void commitMode(CommitMode mode) { this.mode = mode; }
    @Override public void ambient(Runnable work) {
        if (AMBIENT.get() != null) throw error(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
        AMBIENT.set(this); ambientActive = true;
        try { work.run(); } finally { ambientActive = false; AMBIENT.remove(); }
    }
    @Override public void advance(Duration elapsed) { wall = wall.plus(elapsed); ticks.addAndGet(elapsed.toNanos()); }
    @Override public void exhaust() { ticks.addAndGet(configuration.timeout().toNanos() + 1); }
    @Override public CredentialIssueProof capturedProof() { return captured; }
    @Override public LoginCredentialVerifier.Attempt capturedAttempt() { return attempt; }
    @Override public void expire(CredentialIssueProof input) { synchronized (proofLock) { proofOrigin(input).expired = true; } }
    @Override public void invalidate(boolean admitted, boolean changeMaterial) {
        units().committed(directBudget(), tx -> {
            var l = accounts.acquire(tx, identity); Tx t = tx(tx); Account old = t.data.accounts.get(identity);
            t.data.accounts.put(identity, new Account(nextRevision(), admitted, old.material() + (changeMaterial ? 1 : 0))); return null;
        });
    }
    @Override public void defect(Defect defect) { this.defect = defect; }
    @Override public void close() {
        if (unitActive || ambientActive || lock.isLocked()) throw new IllegalStateException("Fixture still active");
        synchronized (proofLock) { registry.clear(); }
        transactions.clear(); leases.clear(); driver = null; hook = p -> {}; keys.clear();
    }
}
