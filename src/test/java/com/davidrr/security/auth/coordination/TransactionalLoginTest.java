package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.contract.coordination.*;
import com.davidrr.security.jwt.issuance.*;
import org.junit.jupiter.api.Test;
import java.lang.reflect.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.contract.coordination.CredentialProofRetirementContract.*;
import static org.junit.jupiter.api.Assertions.*;

class TransactionalLoginTest {
    record LocalCredential(String assertion) {}
    record FederatedCredential(int ticket) {}
    static ReferenceCoordinatorFixture<LocalCredential> fixtureA() {
        return new ReferenceCoordinatorFixture<>(new ReferenceCoordinatorFixture.Configuration(
                "login-fixture-A", "local", "account-a", "counter-v1", Optional.of("synthetic-a"),
                Duration.ofSeconds(10), Duration.ofSeconds(60), Duration.ofSeconds(120), Duration.ofSeconds(20),
                Duration.ZERO, Duration.ofSeconds(30), "issuer-A", "audience-A"),
                new LocalCredential("accepted"), new LocalCredential("rejected"));
    }
    static ReferenceCoordinatorFixture<FederatedCredential> fixtureB() {
        return new ReferenceCoordinatorFixture<>(new ReferenceCoordinatorFixture.Configuration(
                "login-fixture-B", "federated", "account-b", "generation-v1", Optional.empty(),
                Duration.ofSeconds(15), Duration.ofSeconds(90), Duration.ofSeconds(240), Duration.ofSeconds(25),
                Duration.ofSeconds(1), Duration.ofSeconds(45), "issuer-B", "audience-B"),
                new FederatedCredential(7), new FederatedCredential(8));
    }
    static <C> ReferenceCoordinatorFixture<C> wire(ReferenceCoordinatorFixture<C> f) { return wire(f, f.units()); }
    static <C> ReferenceCoordinatorFixture<C> wire(ReferenceCoordinatorFixture<C> f, AuthUnitOfWork units) {
        var engine = new DefaultTransactionalAuthentication<>(f.policy(), f.verifier(), units, f.accounts(), f.binding(),
                f.store(), f.bounded(), f.revisions(), f.issuer(), f.secrets(), f.evidence(), f.observer(), f.clock(), f.nanos());
        f.driver(engine::login); f.refreshDriver(engine::refresh); return f;
    }
    static void denied(AuthenticationOutcome result, AuthenticationOutcome.Status status, AuthenticationOutcome.Reason reason) {
        assertEquals(status, result.status()); assertEquals(reason, result.reason()); assertTrue(result.credentials().isEmpty());
    }
    @FunctionalInterface interface Preparation {
        PreparedAccessToken apply(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof);
    }
    static AccessTokenIssuer issuer(Preparation prepare) { return new AccessTokenIssuer() {
        @Override public PreparedAccessToken prepareLogin(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof) { return prepare.apply(tx, lease, proof); }
        @Override public PreparedAccessToken prepareRefresh(AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest) { throw new AssertionError("Refresh must not run in II"); }
    }; }
    @SuppressWarnings("unchecked")
    static <T> T proxy(Class<T> type, InvocationHandler handler) {
        return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] {type}, handler);
    }
    static Object call(Object target, Method method, Object[] args) throws Throwable {
        try { return method.invoke(target, args); } catch (InvocationTargetException failure) { throw failure.getCause(); }
    }

    @Test void proofP01AvailableReferenceLosesBindingAndIssuerAuthority() {
        try (var f = fixtureA()) { available(f); }
        try (var f = fixtureB()) { available(f); }
    }
    @Test void proofP02CleanupEvenBeforeBindingAndWithoutRemainingBudget() {
        for (Boundary boundary : List.of(Boundary.IDENTITY, Boundary.POOL, Boundary.ACQUIRE)) try (var f = fixtureA()) {
            f.failAt(boundary); wire(f); var before = f.observe();
            var result = f.login(f.good());
            denied(result, AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE);
            assertEquals(before, f.observe()); assertTrue(f.counts().closes() > 0);
            invalid("[P02] cleanup missed pre-binding proof", () -> f.binding().identity(f.capturedProof()));
            assertEquals(0, f.counts().signatures());
        }
        try (var f = fixtureA()) {
            f.hook(p -> { if (p == Boundary.VERIFIED) f.exhaust(); }); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.BUDGET_EXHAUSTED);
            invalid("[P02] exhausted budget blocked retirement", () -> f.binding().identity(f.capturedProof()));
            assertEquals(0, f.counts().callbacks());
        }
    }
    @Test void proofP03VerifierCleansProofIfItCannotReturnAttempt() { try (var f = fixtureA()) { failedVerify(f); } }
    @Test void proofP04BoundRetiresAcrossEveryDestinationAndRollbackDoesNotRestoreIt() {
        for (CommitMode mode : CommitMode.values()) try (var f = fixtureA()) { boundRetired(f, mode, false); }
        try (var f = fixtureA()) { boundRetired(f, CommitMode.CONFIRMED, true); }
    }
    @Test void proofP05CancelBeforeAndAfterBindingUsesOwnerThreadAndRealRegistry() {
        for (boolean first : List.of(false, true)) try (var f = fixtureA()) { cancellationRace(f, first); }
    }
    @Test void proofP06ClosingBoundProofInsideCallbackPreventsFinalAuthorization() { try (var f = wire(fixtureA())) { closedDuringActiveUnit(f); } }
    @Test void proofP07IndependentAttemptsAuthoritiesAndCrossThreadRejection() throws Exception {
        try (var a = fixtureA(); var b = fixtureB()) {
            independentAttempts(a); independentAttempts(b);
            var attempt = a.verifier().verify(a.good(), a.directBudget()); var proof = attempt.proof();
            var other = b.verifier().verify(b.good(), b.directBudget()); var otherProof = other.proof();
            attempt.close(); assertEquals(b.identity(), b.binding().identity(otherProof));
            invalid("[P07] foreign registry accepted proof", () -> a.binding().identity(otherProof));
            ExecutorService worker = Executors.newSingleThreadExecutor();
            try { finish(worker.submit(() -> invalid("[P07] cross-thread proof accepted", () -> b.binding().identity(otherProof)))); }
            finally { worker.shutdownNow(); assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS)); }
            other.close();
        }
    }
    @Test void proofP08MutantsAreReachedAndFailTheSpecificInvariant() {
        try (var correct = fixtureA()) { available(correct); }
        for (Defect defect : List.of(Defect.CLOSE_NO_OP, Defect.CLOSE_WRAPPER_ONLY)) try (var broken = fixtureA()) {
            broken.defect(defect);
            AssertionError failure = assertThrows(AssertionError.class, () -> available(broken));
            assertTrue(failure.getMessage().contains("[P01]")); assertTrue(broken.counts().defectHits() > 0);
        }
        try (var correct = fixtureA()) { boundRetired(correct, CommitMode.ROLLBACK, false); }
        try (var broken = fixtureA()) {
            broken.defect(Defect.RESURRECT_ROLLBACK);
            AssertionError failure = assertThrows(AssertionError.class, () -> boundRetired(broken, CommitMode.ROLLBACK, false));
            assertTrue(failure.getMessage().contains("[P04]")); assertTrue(broken.counts().defectHits() > 0);
        }
    }

    @Test void loginC01UsesRealIssuerBoundedEvidenceAndCompletePair() {
        try (var f = wire(fixtureA())) {
            var outcome = f.login(f.good()); assertEquals(AuthenticationOutcome.Status.AUTHORIZED, outcome.status());
            assertEquals(AuthenticationOutcome.Reason.NONE, outcome.reason());
            try (var pair = outcome.credentials().orElseThrow()) {
                assertEquals(f.identity(), f.reader().verify(pair.accessToken()).snapshot().identity());
                char[] refresh = pair.refreshToken();
                try {
                    var digest = f.secrets().digest(refresh, f.directBudget());
                    var token = f.observe().tokens().get(digest); assertNotNull(token);
                    var lifetime = f.observe().lifetimes().get(token.owner().sessionId());
                    assertEquals(token.owner(), lifetime.owner()); assertEquals(pair.refreshExpiresAt(), token.expiresAt());
                    assertEquals(f.observe().accounts().get(f.identity()).revision(), token.revision());
                } finally { Arrays.fill(refresh, '\0'); }
                f.publish(outcome);
            }
            assertEquals(1, f.counts().callbacks()); assertEquals(1, f.counts().commits()); assertEquals(1, f.counts().publications());
            assertEquals(List.of(AuthenticationEvidence.Event.LOGIN_PREPARED), f.observe().evidence());
            invalid("[C01] proof survived success", () -> f.binding().identity(f.capturedProof()));
            assertTrue(f.randomBuffersCleared());
        }
    }
    @Test void loginC03WrongNullAndDisabledCredentialsCauseNoUowOrGeneration() {
        try (var f = wire(fixtureA())) {
            var before = f.observe();
            denied(f.login(f.bad()), AuthenticationOutcome.Status.DENIED_NO_WRITES, AuthenticationOutcome.Reason.CREDENTIALS_REJECTED);
            denied(f.login(null), AuthenticationOutcome.Status.DENIED_NO_WRITES, AuthenticationOutcome.Reason.CREDENTIALS_REJECTED);
            assertEquals(before, f.observe()); assertEquals(0, f.counts().callbacks()); assertEquals(0, f.counts().generates());
            f.invalidate(false, false); int callbacks = f.counts().callbacks();
            denied(f.login(f.good()), AuthenticationOutcome.Status.DENIED_NO_WRITES, AuthenticationOutcome.Reason.CREDENTIALS_REJECTED);
            assertEquals(callbacks, f.counts().callbacks()); assertTrue(f.observe().tokens().isEmpty());
        }
    }
    @Test void loginC04ObsoleteExpiredAndDisabledAfterVerificationAreStateRejections() {
        for (int selected = 0; selected < 3; selected++) try (var f = fixtureA()) {
            int choice = selected; AtomicReference<Observation> expected = new AtomicReference<>();
            f.hook(p -> { if (p == Boundary.VERIFIED) {
                if (choice == 0) f.expire(f.capturedProof()); else f.invalidate(choice != 2, choice == 1);
                expected.set(f.observe());
            }}); wire(f);
            var result = f.login(f.good()); assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES, result.status());
            assertTrue(result.credentials().isEmpty()); assertEquals(expected.get(), f.observe());
            assertEquals(0, f.counts().signatures()); assertEquals(0, f.counts().generates());
            invalid("[C04] stale attempt survived cleanup", () -> f.binding().identity(f.capturedProof()));
        }
    }
    @Test void loginC04FalseAndCrossContextProofsAreCapabilityFailures() {
        try (var f = fixtureA(); var other = fixtureB()) {
            var foreign = other.verifier().verify(other.good(), other.directBudget());
            for (var proof : List.of(new CredentialIssueProof() {}, foreign.proof())) {
                f.verifier = (input, budget) -> new LoginCredentialVerifier.Attempt() {
                    @Override public CredentialIssueProof proof() { return proof; }
                    @Override public void close() {}
                }; wire(f);
                denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INVALID_CAPABILITY);
            }
            foreign.close(); assertEquals(0, f.counts().callbacks()); assertEquals(0, f.counts().generates());
        }
    }
    @Test void loginC14RandomDigestAndSigningFailuresDoNotReachStorage() {
        for (boolean digestFailure : List.of(false, true)) try (var f = fixtureA()) {
            var real = f.secrets;
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) {
                    if (!digestFailure) throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
                    return real.generate(budget);
                }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) { throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE); }
            }; wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE);
            assertTrue(f.observe().tokens().isEmpty()); assertEquals(0, f.counts().signatures());
        }
        for (var reason : AccessTokenIssueFailure.values()) try (var f = fixtureA()) {
            f.issuer = issuer((tx, lease, proof) -> { throw new AccessTokenIssueException(reason); }); wire(f);
            var outcome = f.login(f.good()); assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, outcome.status());
            assertEquals(switch (reason) {
                case KEY_UNAVAILABLE -> AuthenticationOutcome.Reason.KEY_UNAVAILABLE;
                case SIGNING_FAILED -> AuthenticationOutcome.Reason.SIGNING_FAILURE;
                case INVALID_TIME -> AuthenticationOutcome.Reason.INVALID_TIME;
                case TOKEN_EXPIRED -> AuthenticationOutcome.Reason.TOKEN_EXPIRED;
                default -> AuthenticationOutcome.Reason.INTEGRITY_FAILURE;
            }, outcome.reason());
            assertTrue(outcome.credentials().isEmpty()); assertTrue(f.observe().tokens().isEmpty());
        }
    }
    @Test void loginC14CustomMalformedAndCrossContextDigestsFailClosed() {
        for (int n = 0; n < 7; n++) try (var f = fixtureA()) {
            int selected = n; RefreshSecrets original = f.secrets;
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) {
                    if (selected == 0) return null;
                    if (selected < 5) return new Secret() {
                        @Override public char[] copy() { return switch (selected) {
                            case 1 -> null; case 2 -> new char[44]; case 3 -> new char[43];
                            default -> ("A".repeat(42) + "B").toCharArray();
                        }; }
                        @Override public void close() {}
                    };
                    return original.generate(budget);
                }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) {
                    if (selected == 5) return null;
                    return new SecureRandomRefreshSecrets("wrong-context", new java.security.SecureRandom()).digest(input, budget);
                }
            }; wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertTrue(f.observe().tokens().isEmpty()); assertEquals(0, f.counts().signatures());
        }
    }
    @Test void loginC15BoundedNullMissingAndIncoherentResponsesAbortTogether() {
        for (int n = 0; n < 9; n++) try (var f = fixtureA()) {
            int selected = n;
            if (n == 0) {
                var real = f.bounded; f.bounded = proxy(BoundedRefreshSessionStore.class, (p, method, args) ->
                        method.getName().equals("createBounded") ? null : call(real, method, args));
            } else if (n <= 3) f.lifetimeTransform = value -> switch (selected) {
                case 1 -> null;
                case 2 -> new SessionLifetimeView(value.owner(), value.startedAt(), value.absoluteExpiresAt().plusSeconds(1));
                default -> new SessionLifetimeView(value.owner(), value.startedAt().minusSeconds(1), value.absoluteExpiresAt());
            };
            else f.tokenTransform = v -> switch (selected) {
                case 4 -> null;
                case 5 -> new RefreshTokenView(new RefreshOwner(v.owner().identity(), new SessionId("foreign-session")), v.revision(), v.state(), v.expiresAt(), v.rotatedAt(), v.closeReason(), false, false);
                case 6 -> new RefreshTokenView(v.owner(), new SecurityRevision("counter-v1", "999"), v.state(), v.expiresAt(), v.rotatedAt(), v.closeReason(), false, false);
                case 7 -> new RefreshTokenView(v.owner(), v.revision(), RefreshTokenState.EXPIRED, v.expiresAt(), Optional.empty(), Optional.empty(), false, false);
                default -> new RefreshTokenView(v.owner(), v.revision(), v.state(), v.expiresAt().plusSeconds(1), v.rotatedAt(), v.closeReason(), false, false);
            };
            var before = f.observe(); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertEquals(before, f.observe()); assertEquals(0, f.counts().commits());
        }
    }
    @Test void loginC15DuplicateDigestIsIntegrityWithoutRegeneration() {
        try (var f = fixtureA()) {
            RefreshSecrets original = f.secrets; AtomicInteger samples = new AtomicInteger();
            f.secrets = new RefreshSecrets() {
                @Override public Secret generate(AuthOperationBudget budget) {
                    samples.incrementAndGet(); return new Secret() {
                        char[] value = "A".repeat(43).toCharArray();
                        @Override public char[] copy() { return value.clone(); }
                        @Override public void close() { Arrays.fill(value, '\0'); }
                    };
                }
                @Override public RefreshDigest digest(char[] input, AuthOperationBudget budget) { return original.digest(input, budget); }
            }; wire(f);
            var first = f.login(f.good()); first.credentials().orElseThrow().close(); var before = f.observe();
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertEquals(before, f.observe()); assertEquals(2, samples.get()); assertEquals(2, f.counts().callbacks());
        }
    }

    @Test void publicationC13C15C16FailuresRollbackEveryMandatoryResource() {
        for (Boundary point : List.of(Boundary.BEFORE_CREATE, Boundary.AFTER_CREATE, Boundary.BEFORE_EVIDENCE,
                Boundary.AFTER_EVIDENCE, Boundary.BEFORE_COMMIT)) try (var f = wire(fixtureA())) {
            CoordinatorPublicationContract.mandatoryFailure(f, point);
        }
    }
    @Test void publicationC16C17RollbackAndBothUnknownDestinationsNeverPublishOrRetry() {
        for (CommitMode mode : List.of(CommitMode.ROLLBACK, CommitMode.UNKNOWN_NOT_DURABLE, CommitMode.UNKNOWN_DURABLE))
            try (var f = wire(fixtureA())) { CoordinatorPublicationContract.destination(f, mode); }
    }
    @Test void publicationC20DurableAggregateIsNotAckAndCannotReturnCredentials() { try (var f = wire(fixtureA())) { CoordinatorPublicationContract.ackBarrier(f); } }
    @Test void publicationC20ReachedMutantFailsByPrematureDeliveryInvariant() {
        try (var correct = wire(fixtureA())) { CoordinatorPublicationContract.ackBarrier(correct); }
        try (var broken = wire(fixtureA())) {
            broken.defect(Defect.EARLY_PUBLICATION);
            var failure = assertThrows(AssertionError.class, () -> broken.login(broken.good()));
            assertEquals("[C20] publication before ACK return", failure.getMessage());
            assertEquals(1, broken.counts().defectHits()); assertEquals(1, broken.counts().earlyPublications());
            assertEquals(0, broken.counts().publications()); assertTrue(broken.observe().tokens().isEmpty());
        }
    }
    @Test void publicationC19BudgetAfterAckIsConfirmedFailure() { try (var f = wire(fixtureA())) { CoordinatorPublicationContract.postAckBudget(f); } }
    @Test void publicationC17UnknownRollbackDestinationOutranksTheTriggeringEvidenceFailure() {
        try (var f = wire(fixtureA())) {
            var before = f.observe(); f.commitMode(CommitMode.UNKNOWN_NOT_DURABLE); f.failAt(Boundary.AFTER_EVIDENCE);
            denied(f.login(f.good()), AuthenticationOutcome.Status.COMMIT_UNKNOWN, AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE);
            assertEquals(before, f.observe()); assertEquals(1, f.counts().callbacks()); assertEquals(0, f.counts().publications());
        }
    }
    @Test void loginC23AmbientAndNestingAreRejectedAndAttemptIsRetired() {
        try (var f = wire(fixtureA())) {
            f.ambient(() -> denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INCOMPATIBLE_TRANSACTION));
            assertEquals(0, f.counts().callbacks()); invalid("[P02] ambient attempt retained", () -> f.binding().identity(f.capturedProof()));
            f.units().committed(f.directBudget(), tx -> {
                denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INCOMPATIBLE_TRANSACTION);
                invalid("[P02] nested attempt retained", () -> f.binding().identity(f.capturedProof())); return null;
            });
            assertEquals(1, f.counts().callbacks()); assertTrue(f.observe().tokens().isEmpty());
        }
    }
    @Test void loginC23RetiredForeignAndCommittingCapabilitiesCannotIssue() {
        try (var f = fixtureA(); var other = fixtureB()) {
            var a = f.verifier().verify(f.good(), f.directBudget()); var proof = a.proof();
            AtomicReference<AuthTransaction> txRef = new AtomicReference<>(); AtomicReference<AccountIssueLease> leaseRef = new AtomicReference<>();
            f.hook(p -> { if (p == Boundary.BEFORE_COMMIT) invalid("[C23] COMMITTING handle accepted", () -> f.issuer().prepareLogin(txRef.get(), leaseRef.get(), proof)); });
            f.units().committed(f.directBudget(), tx -> { txRef.set(tx); leaseRef.set(f.accounts().acquire(tx, f.identity()));
                f.binding().requireCurrent(tx, leaseRef.get(), proof); return null; });
            invalid("[C23] retired tx accepted", () -> f.issuer().prepareLogin(txRef.get(), leaseRef.get(), proof));
            f.hook(p -> {});
            other.units().committed(other.directBudget(), tx -> {
                invalid("[C23] crossed tx accepted", () -> f.issuer().prepareLogin(tx, other.accounts().acquire(tx, other.identity()), proof)); return null;
            }); a.close(); assertEquals(0, f.counts().signatures());
        }
    }
    @Test void loginC23ContextMismatchAndCallbackRetryAreIntegrityFailures() {
        try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy("different-context", p.operationTimeout(), p.refreshTtl(), p.sessionMaxLifetime(), p.replayWindow(), p.publicationMargin(), p.replayPolicy()); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertEquals(0, f.counts().generates());
        }
        try (var f = fixtureA()) {
            AuthUnitOfWork raw = f.units();
            wire(f, new AuthUnitOfWork() {
                @Override public <T> T committed(AuthOperationBudget budget, java.util.function.Function<AuthTransaction,T> callback) {
                    return raw.committed(budget, tx -> { callback.apply(tx); return callback.apply(tx); });
                }
            });
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertTrue(f.observe().tokens().isEmpty()); assertEquals(1, f.counts().signatures());
        }
    }
    @Test void loginC24TwoInitialConsumersHaveIndependentAuthoritiesAndReaders() {
        try (var a = wire(fixtureA()); var b = wire(fixtureB())) {
            for (int n = 0; n < 2; n++) {
                var one = a.login(a.good()); var two = b.login(b.good());
                try (var x = one.credentials().orElseThrow(); var y = two.credentials().orElseThrow()) {
                    assertEquals(a.identity(), a.reader().verify(x.accessToken()).snapshot().identity());
                    assertEquals(b.identity(), b.reader().verify(y.accessToken()).snapshot().identity());
                    assertEquals(SecurityValidationFailure.TOKEN_INVALID, assertThrows(SecurityValidationException.class, () -> a.reader().verify(y.accessToken())).failure());
                    assertEquals(SecurityValidationFailure.TOKEN_INVALID, assertThrows(SecurityValidationException.class, () -> b.reader().verify(x.accessToken())).failure());
                    assertNotEquals(x.refreshExpiresAt(), y.refreshExpiresAt());
                }
            }
            assertEquals(2, a.observe().tokens().size()); assertEquals(2, b.observe().tokens().size());
            assertEquals("counter-v1", a.observe().accounts().get(a.identity()).revision().scheme());
            assertEquals("generation-v1", b.observe().accounts().get(b.identity()).revision().scheme());
        }
    }
    @Test void loginC26CompleteFacadeHasExactPublicSurface() {
        Class<?> type = DefaultTransactionalAuthentication.class;
        assertTrue(Modifier.isFinal(type.getModifiers())); assertTrue(Modifier.isPublic(type.getModifiers()));
        assertTrue(TransactionalAuthentication.class.isAssignableFrom(type)); assertEquals(1, type.getConstructors().length);
        assertEquals(14, type.getConstructors()[0].getParameterCount());
        assertEquals(Set.of("login", "refresh"), Arrays.stream(type.getDeclaredMethods()).filter(m -> Modifier.isPublic(m.getModifiers())).map(Method::getName).collect(java.util.stream.Collectors.toSet()));
        for (Method method : type.getDeclaredMethods()) {
            assertFalse(Modifier.isProtected(method.getModifiers()));
        }
    }

    @Test void loginC23FakeHandlesAreRejectedBeforeGettersAndStaleFenceCannotSign() {
        try (var f = fixtureA()) {
            var attempt = f.verifier().verify(f.good(), f.directBudget()); var proof = attempt.proof();
            f.units().committed(f.directBudget(), tx -> {
                var lease = f.accounts().acquire(tx, f.identity());
                var fake = new AuthTransaction() {
                    @Override public String securityContextId() { throw new AssertionError("Fake context getter reached"); }
                    @Override public AuthOperationBudget budget() { throw new AssertionError("Fake budget getter reached"); }
                };
                invalid("[C23] false transaction reached signer", () -> f.issuer().prepareLogin(fake, lease, proof));
                invalid("[C23] false lease reached signer", () -> f.issuer().prepareLogin(tx, new AccountIssueLease() {}, proof));
                f.fence(lease);
                invalid("[C23] stale fence reached signer", () -> f.issuer().prepareLogin(tx, lease, proof)); return null;
            }); attempt.close(); assertEquals(0, f.counts().signatures());
        }
    }
    @Test void loginC23TransactionCannotReplaceTheOperationBudget() {
        try (var f = fixtureA()) {
            var before = f.observe();
            var attempts = new AtomicInteger(); var units = new AtomicInteger();
            f.hook(point -> {
                if (point == Boundary.VERIFIED) attempts.incrementAndGet();
                if (point == Boundary.POOL) units.incrementAndGet();
            });
            var raw = f.units(); var originalAccounts = f.accounts;
            AtomicReference<AuthTransaction> realTx = new AtomicReference<>();
            f.accounts = new AccountIssueStatePort() {
                @Override public AccountIssueLease acquire(AuthTransaction tx, SecurityIdentity identity) { return originalAccounts.acquire(realTx.get(), identity); }
                @Override public void requireActive(AuthTransaction tx, AccountIssueLease lease) { throw new AssertionError("Budget mismatch was not rejected"); }
                @Override public AccountSecuritySnapshot requireCurrent(AuthTransaction tx, AccountIssueLease lease) { throw new AssertionError("Budget mismatch was not rejected"); }
            };
            wire(f, new AuthUnitOfWork() {
                @Override public <T> T committed(AuthOperationBudget budget, java.util.function.Function<AuthTransaction,T> callback) {
                    return raw.committed(budget, tx -> {
                        realTx.set(tx);
                        return callback.apply(new AuthTransaction() {
                            @Override public String securityContextId() { return f.policy().securityContextId(); }
                            @Override public AuthOperationBudget budget() { return f.directBudget(); }
                        });
                    });
                }
            });
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
            assertEquals(0, f.counts().generates()); assertTrue(f.observe().tokens().isEmpty());
            assertEquals(0, f.counts().publications()); assertEquals(0, f.counts().earlyPublications());
            assertEquals(1, attempts.get(), "[T03] authentication retried");
            assertEquals(1, units.get(), "[T03] unit retried");
            assertEquals(1, f.counts().callbacks(), "[T03] callback retried");
            assertEquals(before, f.observe(), "[T03] rejection changed durable state");
            var proof = f.capturedProof(); assertNotNull(proof);
            invalid("[T03] rejected login retained proof identity authority", () -> f.binding().identity(proof));
            // Probe in a fresh valid unit, after measuring the rejected operation alone.
            f.accounts = originalAccounts;
            probes(f, proof, "[T03]");
            assertEquals(before, f.observe(), "[T03] retired-proof probes changed durable state");
            assertEquals(0, f.counts().signatures());
        }
    }
    @Test void loginC13NoOpEvidenceCannotBeCertifiedByTheDurableOracle() {
        try (var correct = wire(fixtureA())) { SessionLifetimeContract.initialLogin(correct); }
        try (var broken = wire(fixtureA())) {
            broken.defect(Defect.EVIDENCE_NO_OP);
            var failure = assertThrows(AssertionError.class, () -> SessionLifetimeContract.initialLogin(broken));
            assertTrue(failure.getMessage().contains("[L01]")); assertEquals(1, broken.counts().defectHits());
        }
    }
}
