package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.*;
import com.davidrr.security.contract.coordination.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static com.davidrr.security.auth.coordination.TransactionalLoginTest.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.contract.coordination.CoordinatorReplayContract.login;
import static org.junit.jupiter.api.Assertions.*;

class TransactionalRefreshTest {
    @Test void c02RotationUsesRealIssuerAndPreservesLifetimeInBothConsumers() {
        try (var a = wire(fixtureA()); var b = wire(fixtureB())) { rotation(a); rotation(b); }
    }
    private static <C> void rotation(ReferenceCoordinatorFixture<C> f) {
        char[] original = login(f), next = null;
        try {
            var before = f.observe(); var outcome = f.refresh(original);
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED, outcome.status());
            f.publish(outcome);
            try (var pair = outcome.credentials().orElseThrow()) {
                next = pair.refreshToken(); assertTrue(RefreshClassifier.canonical(next)); assertFalse(Arrays.equals(original, next));
                assertNotNull(f.reader().verify(pair.accessToken()));
            }
            assertEquals(before.lifetimes(), f.observe().lifetimes());
            assertEquals(2, f.observe().tokens().size());
            assertEquals(1, f.observe().tokens().values().stream().filter(t -> t.state() == RefreshTokenState.ROTATED).count());
            assertEquals(1, f.observe().tokens().values().stream().filter(t -> t.state() == RefreshTokenState.ACTIVE).count());
            assertEquals(List.of(AuthenticationEvidence.Event.LOGIN_PREPARED, AuthenticationEvidence.Event.REFRESH_PREPARED), f.observe().evidence());
        } finally { Arrays.fill(original, '\0'); if (next != null) Arrays.fill(next, '\0'); }
    }
    @Test void c05MalformedDoesNotLookupAndCallerIsUnmodified() {
        try (var f = fixtureA()) {
            f.store = proxy(AtomicRefreshSessionStore.class, (p,m,args) -> { throw new AssertionError("[C05] malformed reached store"); }); wire(f);
            for (char[] malformed : new char[][] {null, new char[0], new char[42], new char[100000], "A".repeat(42).concat("B").toCharArray(), " ".repeat(43).toCharArray()}) {
                var result = f.refresh(malformed);
                denied(result, AuthenticationOutcome.Status.DENIED_NO_WRITES, AuthenticationOutcome.Reason.REFRESH_INVALID);
            }
            assertEquals(0, f.counts().callbacks());
        }
        try (var f = wire(fixtureA())) {
            char[] unknown = "A".repeat(43).toCharArray(), copy = unknown.clone();
            denied(f.refresh(unknown), AuthenticationOutcome.Status.DENIED_NO_WRITES, AuthenticationOutcome.Reason.REFRESH_INVALID);
            assertArrayEquals(copy, unknown); assertEquals(0, f.counts().callbacks()); Arrays.fill(unknown, '\0'); Arrays.fill(copy, '\0');
        }
    }
    @Test void c07c10c11AccountAndDedupe() { try (var f = wire(fixtureA())) { CoordinatorReplayContract.accountAndDedup(f); } }
    @Test void c10AccountClosesDifferentSessionsAndDistinctConsumedCanCreateNewIncident() {
        try(var f=wire(fixtureA())) {
            char[] first=login(f), other=login(f), second=null, newlyLogged=null;
            try {
                try(var pair=f.refresh(first).credentials().orElseThrow()) { second=pair.refreshToken(); }
                f.refresh(second).credentials().orElseThrow().close();
                var before=f.observe().accounts().get(f.identity()).revision();
                CoordinatorReplayContract.denied(f.refresh(first),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
                assertEquals(2,f.observe().lifetimes().size());
                assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed),"[C10] ACCOUNT must close other SessionIds");
                var after=f.observe().accounts().get(f.identity()).revision(); assertNotEquals(before,after);
                newlyLogged=login(f); var fresh=f.observe();
                CoordinatorReplayContract.denied(f.refresh(first),AuthenticationOutcome.Status.DENIED_NO_WRITES);
                assertEquals(fresh,f.observe());
                CoordinatorReplayContract.denied(f.refresh(second),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
                assertNotEquals(after,f.observe().accounts().get(f.identity()).revision());
                assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed));
                assertEquals(2,f.observe().evidence().stream().filter(e->e==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
            } finally {Arrays.fill(first,'\0');Arrays.fill(other,'\0');if(second!=null)Arrays.fill(second,'\0');if(newlyLogged!=null)Arrays.fill(newlyLogged,'\0');}
        }
    }
    @Test void c07ReplayAfterClosureAndOldRevisionAndDisabledAccount() {
        try (var f = wire(fixtureA())) {
            char[] old = login(f);
            try {
                f.refresh(old).credentials().orElseThrow().close();
                f.units().committed(f.directBudget(), tx -> { var l = f.accounts().acquire(tx, f.identity()); f.store().revokeAll(tx,l,SessionCloseReason.LOGOUT_ALL,f.clock().instant()); return null; });
                f.invalidate(false, true); var before = f.observe().accounts().get(f.identity()).revision();
                CoordinatorReplayContract.denied(f.refresh(old), AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
                assertNotEquals(before, f.observe().accounts().get(f.identity()).revision());
            } finally { Arrays.fill(old, '\0'); }
        }
    }
    @Test void c07ReplayWindowExactAndPreviouslyRecordedSurvivesExpiry() {
        for (long offset : new long[] {-1,0,1}) try (var f = wire(fixtureA())) {
            char[] old = login(f);
            try {
                f.refresh(old).credentials().orElseThrow().close(); f.advance(f.policy().replayWindow().plusNanos(offset));
                CoordinatorReplayContract.denied(f.refresh(old), offset < 0 ? AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED : AuthenticationOutcome.Status.DENIED_NO_WRITES);
                if (offset < 0) { f.advance(Duration.ofSeconds(100)); CoordinatorReplayContract.denied(f.refresh(old), AuthenticationOutcome.Status.DENIED_NO_WRITES); }
            } finally { Arrays.fill(old, '\0'); }
        }
    }
    @Test void c06ExpiredRevokedStaleAndNotAdmitted() {
        for (int scenario = 0; scenario < 4; scenario++) try (var f = wire(fixtureA())) {
            char[] old = login(f);
            try {
                AuthenticationOutcome.Reason expected;
                if (scenario == 0) { f.advance(f.policy().refreshTtl()); expected = AuthenticationOutcome.Reason.REFRESH_EXPIRED; }
                else if (scenario == 1) {
                    f.units().committed(f.directBudget(), tx -> { var l = f.accounts().acquire(tx, f.identity()); f.store().revokeAll(tx,l,SessionCloseReason.ADMINISTRATIVE,f.clock().instant()); return null; });
                    expected = AuthenticationOutcome.Reason.REFRESH_REVOKED;
                } else { f.invalidate(scenario == 2, true); expected = AuthenticationOutcome.Reason.ACCOUNT_STATE_REJECTED; }
                var before = f.observe(); denied(f.refresh(old), AuthenticationOutcome.Status.DENIED_NO_WRITES, expected); assertEquals(before, f.observe());
            } finally { Arrays.fill(old, '\0'); }
        }
    }
    @ParameterizedTest @EnumSource(CommitMode.class) void c17RotationDestinations(CommitMode mode) {
        try (var f = wire(fixtureA())) { CoordinatorPublicationContract.refreshDestination(f, mode); }
    }
    @Test void c12ReplayFailuresAreAtomicAtEveryWrite() {
        for (Boundary point : List.of(Boundary.AFTER_REPLAY, Boundary.AFTER_REVOKE, Boundary.AFTER_REVISION, Boundary.AFTER_EVIDENCE, Boundary.BEFORE_COMMIT))
            try (var f = wire(fixtureA())) { CoordinatorReplayContract.replayFailure(f, point, CommitMode.CONFIRMED); }
        for (CommitMode mode : List.of(CommitMode.ROLLBACK, CommitMode.UNKNOWN_DURABLE, CommitMode.UNKNOWN_NOT_DURABLE))
            try (var f = wire(fixtureA())) { CoordinatorReplayContract.replayFailure(f, null, mode); }
    }
    @Test void c08ConcurrentSameRefresh() throws Exception { try (var f = wire(fixtureA())) { CoordinatorConcurrencyContract.sameDigest(f); } }
    @Test void c11ConcurrentSameReplay() throws Exception { try (var f = wire(fixtureA())) { CoordinatorConcurrencyContract.duplicateReplay(f); } }
    @Test void c20AckHeldHasNoPublication() throws Exception { try (var f = wire(fixtureA())) { CoordinatorPublicationContract.refreshAckBarrier(f); } }
    @Test void c21NotCurrentStillActiveIsIntegrityAndNoSecondConsume() {
        try (var f = fixtureA()) {
            var raw = f.bounded; AtomicInteger calls = new AtomicInteger();
            f.bounded = proxy(BoundedRefreshSessionStore.class, (p,m,args) -> {
                if (m.getName().equals("consumeAndCreateBounded")) { calls.incrementAndGet(); return ConsumeResult.NOT_CURRENT; }
                return call(raw,m,args);
            }); wire(f); char[] old = login(f);
            try {
                var before = f.observe(); denied(f.refresh(old), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
                assertEquals(1,calls.get()); assertEquals(before, f.observe());
            } finally { Arrays.fill(old, '\0'); }
        }
    }
    @Test void c14c15ProviderSigningStoreEvidenceAndCollisionFailuresDoNotPublish() {
        for (Boundary boundary : List.of(Boundary.AFTER_SIGN, Boundary.BEFORE_ROTATE, Boundary.AFTER_ROTATE, Boundary.BEFORE_EVIDENCE, Boundary.AFTER_EVIDENCE))
            try (var f = wire(fixtureA())) {
                char[] old = login(f); try { var before = f.observe(); f.failAt(boundary);
                    var result = f.refresh(old); assertTrue(result.credentials().isEmpty()); assertEquals(before,f.observe());
                } finally { Arrays.fill(old,'\0'); }
            }
        try (var f = fixtureA()) {
            var concrete = f.secrets; AtomicReference<char[]> collision = new AtomicReference<>();
            f.secrets = new RefreshSecrets() {
                public Secret generate(AuthOperationBudget b) { return collision.get() == null ? concrete.generate(b) : new Secret() {
                    public char[] copy() { return collision.get().clone(); } public void close() {}
                }; }
                public RefreshDigest digest(char[] input, AuthOperationBudget b) { return concrete.digest(input,b); }
            }; wire(f); char[] old = login(f); collision.set(old);
            try { var before=f.observe(); denied(f.refresh(old),AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,AuthenticationOutcome.Reason.INTEGRITY_FAILURE); assertEquals(before,f.observe()); }
            finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c24CrossContextDoesNotRevokeOrExpose() {
        try (var a=wire(fixtureA()); var b=wire(fixtureB())) {
            char[] presented=login(a); try { var before=b.observe(); denied(b.refresh(presented),AuthenticationOutcome.Status.DENIED_NO_WRITES,AuthenticationOutcome.Reason.REFRESH_INVALID); assertEquals(before,b.observe()); }
            finally { Arrays.fill(presented,'\0'); }
        }
    }
    @Test void c28ReplayMarkerMutantIsCaughtByDurableInvariant() {
        try(var correct=wire(fixtureA())) { CoordinatorReplayContract.accountAndDedup(correct); }
        try(var mutant=wire(fixtureA())) {
            mutant.defect(Defect.REPLAY_NO_DEDUP);
            AssertionError failure=assertThrows(AssertionError.class,()->CoordinatorReplayContract.accountAndDedup(mutant));
            assertTrue(failure.getMessage().contains("[C11] durable incident marker")); assertTrue(mutant.counts().defectHits()>0);
        }
    }
    @Test void c28LifetimeMutantIsCaughtByProtectedReadback() {
        try(var correct=wire(fixtureA())) { rotation(correct); }
        try(var mutant=wire(fixtureA())) {
            char[] old=login(mutant); mutant.defect(Defect.EXTEND_LIFETIME); var before=mutant.observe();
            try { denied(mutant.refresh(old),AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,AuthenticationOutcome.Reason.INTEGRITY_FAILURE); assertEquals(before,mutant.observe()); assertEquals(1,mutant.counts().defectHits()); }
            finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void lifetimeChainAndDirectBoundedContract() {
        try(var f=wire(fixtureA())) { SessionLifetimeContract.refreshChain(f); }
        try(var f=fixtureA()) { SessionLifetimeContract.creationAndRotationPreserveLifetime(lifetimeFixture(f)); }
        try(var f=fixtureA()) { SessionLifetimeContract.extensionFailsAndEqualityDoesNotConsume(lifetimeFixture(f)); }
        try(var f=fixtureA()) { SessionLifetimeContract.rollbackIncludesLifetimeAndToken(lifetimeFixture(f)); }
    }
    private static SessionLifetimeContract.Fixture lifetimeFixture(ReferenceCoordinatorFixture<?> f) {
        return new SessionLifetimeContract.Fixture() {
            public AuthUnitOfWork units() { return f.units(); }
            public AccountIssueStatePort accounts() { return f.accounts(); }
            public AtomicRefreshSessionStore store() { return f.store(); }
            public BoundedRefreshSessionStore bounded() { return f.bounded(); }
            public AuthOperationBudget budget() { return f.directBudget(); }
            public com.davidrr.security.account.SecurityIdentity identity() { return f.identity(); }
            public SessionLifetimeContract.Observation observe() { return new SessionLifetimeContract.Observation(f.observe().tokens(),f.observe().lifetimes()); }
        };
    }
    @Test void c28RefreshEarlyPublicationMutantIsReachedAtSignerAndRejected() {
        try(var correct=wire(fixtureA())) { rotation(correct); }
        try(var mutant=wire(fixtureA())) {
            char[] old=login(mutant); mutant.defect(Defect.EARLY_PUBLICATION);
            try {
                AssertionError rejected=assertThrows(AssertionError.class,()->mutant.refresh(old));
                assertEquals("[C20] publication before ACK return",rejected.getMessage());
                assertEquals(1,mutant.counts().defectHits()); assertEquals(1,mutant.counts().earlyPublications());
            } finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c14GeneratorAndIssuerErrorsAreNotRetried() {
        for(boolean generator : List.of(false,true)) try(var f=fixtureA()) {
            var rawSecrets=f.secrets; var rawIssuer=f.issuer; AtomicBoolean armed=new AtomicBoolean(); AtomicInteger failures=new AtomicInteger();
            f.secrets=new RefreshSecrets() {
                public Secret generate(AuthOperationBudget b) { if(armed.get() && generator) { failures.incrementAndGet(); throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE); } return rawSecrets.generate(b); }
                public RefreshDigest digest(char[] input,AuthOperationBudget b) { return rawSecrets.digest(input,b); }
            };
            f.issuer=new com.davidrr.security.jwt.issuance.AccessTokenIssuer() {
                public com.davidrr.security.jwt.issuance.PreparedAccessToken prepareLogin(AuthTransaction t,AccountIssueLease l,CredentialIssueProof p) { return rawIssuer.prepareLogin(t,l,p); }
                public com.davidrr.security.jwt.issuance.PreparedAccessToken prepareRefresh(AuthTransaction t,AccountIssueLease l,RefreshDigest d) {
                    if(armed.get() && !generator) { failures.incrementAndGet(); throw new com.davidrr.security.jwt.issuance.AccessTokenIssueException(com.davidrr.security.jwt.issuance.AccessTokenIssueFailure.SIGNING_FAILED); }
                    return rawIssuer.prepareRefresh(t,l,d);
                }
            };
            wire(f); char[] old=login(f); armed.set(true);
            try { var before=f.observe(); var result=f.refresh(old); assertTrue(result.credentials().isEmpty()); assertEquals(before,f.observe()); assertEquals(1,failures.get());
                assertEquals(generator?AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE:AuthenticationOutcome.Reason.SIGNING_FAILURE,result.reason());
            } finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c21NotCurrentReclassifiesTerminalExactlyOnceAndDestroysPrepared() {
        try(var f=fixtureA()) {
            var raw=f.bounded; AtomicInteger consume=new AtomicInteger(); AtomicBoolean lost=new AtomicBoolean();
            f.bounded=proxy(BoundedRefreshSessionStore.class,(p,m,args)->{
                if(m.getName().equals("consumeAndCreateBounded")) { consume.incrementAndGet(); lost.set(true); return ConsumeResult.NOT_CURRENT; }
                return call(raw,m,args);
            });
            // Protected terminal observation models a stale preparation losing eligibility.
            f.tokenTransform=t->lost.get()?new RefreshTokenView(t.owner(),t.revision(),RefreshTokenState.EXPIRED,t.expiresAt(),Optional.empty(),Optional.empty(),false,false):t;
            wire(f); char[] old=login(f);
            try { var before=f.observe(); denied(f.refresh(old),AuthenticationOutcome.Status.DENIED_NO_WRITES,AuthenticationOutcome.Reason.REFRESH_EXPIRED);
                assertEquals(1,consume.get()); assertEquals(before,f.observe()); }
            finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c21NotCurrentReclassifiesRotatedWithoutSecondConsume() {
        try(var f=fixtureA()) {
            var raw=f.bounded; AtomicBoolean lost=new AtomicBoolean(); AtomicInteger consumes=new AtomicInteger();
            f.bounded=proxy(BoundedRefreshSessionStore.class,(p,m,args)->{
                if(m.getName().equals("consumeAndCreateBounded")) { consumes.incrementAndGet(); lost.set(true); return ConsumeResult.NOT_CURRENT; }
                return call(raw,m,args);
            });
            // A recorded consumed view must deny without another ACCOUNT effect. No mutation is
            // attributed to NOT_CURRENT: its durable aggregate remains unchanged.
            f.tokenTransform=t->lost.get()?new RefreshTokenView(t.owner(),t.revision(),RefreshTokenState.ROTATED,t.expiresAt(),Optional.of(f.clock().instant()),Optional.empty(),true,true):t;
            wire(f); char[] old=login(f);
            try { var before=f.observe(); CoordinatorReplayContract.denied(f.refresh(old),AuthenticationOutcome.Status.DENIED_NO_WRITES);
                assertEquals(1,consumes.get()); assertEquals(before,f.observe()); }
            finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c14GeneratedMalformedOrWrongContextDigestAborts() {
        for(boolean malformed:List.of(false,true)) try(var f=fixtureA()) {
            var raw=f.secrets; AtomicBoolean armed=new AtomicBoolean();
            f.secrets=new RefreshSecrets() {
                public Secret generate(AuthOperationBudget b) { return armed.get()&&malformed?new Secret(){ public char[] copy(){return new char[43];} public void close(){} }:raw.generate(b); }
                public RefreshDigest digest(char[] input,AuthOperationBudget b) { return armed.get()&&!malformed?new RefreshDigest("0".repeat(64)):raw.digest(input,b); }
            }; wire(f); char[] old=login(f); armed.set(true);
            try { var before=f.observe(); denied(f.refresh(old),AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,AuthenticationOutcome.Reason.INTEGRITY_FAILURE); assertEquals(before,f.observe()); }
            finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void c20SeparateOperationPlanDoesNotBorrowAckFromConfirmedOperation() throws Exception {
        try(var f=wire(fixtureA())) {
            char[] original=login(f); var pool=Executors.newFixedThreadPool(2);
            var durable=new CountDownLatch(1); var release=new CountDownLatch(1);
            try {
                var unknown=pool.submit(()->{
                    f.nextOperation(CommitMode.UNKNOWN_DURABLE,null,p->{ if(p==Boundary.AFTER_DURABLE_BEFORE_ACK){ durable.countDown(); try { assertTrue(release.await(5,TimeUnit.SECONDS)); } catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);} }});
                    var result=f.refresh(original); return Map.entry(f.operationId(),result);
                });
                assertTrue(durable.await(5,TimeUnit.SECONDS));
                var replay=pool.submit(()->{ f.nextOperation(CommitMode.CONFIRMED,null,p->{}); var result=f.refresh(original); return Map.entry(f.operationId(),result); });
                release.countDown(); var u=unknown.get(8,TimeUnit.SECONDS); var r=replay.get(8,TimeUnit.SECONDS);
                assertEquals(AuthenticationOutcome.Status.COMMIT_UNKNOWN,u.getValue().status());
                CoordinatorReplayContract.denied(r.getValue(),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
                var logs=f.operationObservations();
                var ul=logs.stream().filter(o->o.id()==u.getKey()).findFirst().orElseThrow();
                var rl=logs.stream().filter(o->o.id()==r.getKey()).findFirst().orElseThrow();
                assertTrue(ul.durable()); assertFalse(ul.ack()); assertEquals(0,ul.publications()); assertEquals(1,ul.callbacks());
                assertTrue(rl.ack()); assertTrue(rl.durable()); assertEquals(1,rl.callbacks()); assertEquals(0,rl.publications());
                assertEquals(1,f.observe().evidence().stream().filter(e->e==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
            } finally { release.countDown(); pool.shutdownNow(); assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS)); Arrays.fill(original,'\0'); }
        }
    }
    @Test void c22InvalidationWinsBeforeLease() throws Exception {
        try(var f=wire(fixtureA())) {
            char[] original=login(f); var ready=new CountDownLatch(1); var release=new CountDownLatch(1); var worker=Executors.newSingleThreadExecutor();
            try {
                var result=worker.submit(()->{
                    f.nextOperation(CommitMode.CONFIRMED,null,p->{if(p==Boundary.ACQUIRE){ready.countDown();try{assertTrue(release.await(5,TimeUnit.SECONDS));}catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}}});
                    return f.refresh(original);
                });
                assertTrue(ready.await(5,TimeUnit.SECONDS)); f.invalidate(false,true); var invalidated=f.observe(); release.countDown();
                denied(result.get(8,TimeUnit.SECONDS),AuthenticationOutcome.Status.DENIED_NO_WRITES,AuthenticationOutcome.Reason.ACCOUNT_STATE_REJECTED);
                assertEquals(invalidated,f.observe()); assertEquals(1,f.observe().tokens().size());
            } finally {release.countDown();worker.shutdownNow();assertTrue(worker.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(original,'\0');}
        }
    }
    @Test void c22InvalidationAfterRefreshRejectsIssuedJwt() throws Exception {
        try(var f=wire(fixtureA())) {
            char[] original=login(f);var ready=new CountDownLatch(1);var release=new CountDownLatch(1);var worker=Executors.newSingleThreadExecutor();
            try {
                f.nextOperation(CommitMode.CONFIRMED,null,p->{});
                var future=worker.submit(()->{
                    f.nextOperation(CommitMode.CONFIRMED,null,p->{if(p==Boundary.BEFORE_COMMIT){ready.countDown();try{assertTrue(release.await(5,TimeUnit.SECONDS));}catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}}});
                    var result=f.refresh(original); if(result.status()==AuthenticationOutcome.Status.AUTHORIZED)f.publish(result);return result;
                });
                assertTrue(ready.await(5,TimeUnit.SECONDS));release.countDown();var result=future.get(8,TimeUnit.SECONDS);
                assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());
                try(var pair=result.credentials().orElseThrow()){assertNotNull(f.reader().verify(pair.accessToken()));f.invalidate(false,true);assertEquals(com.davidrr.security.account.SecurityValidationFailure.ACCOUNT_NOT_ADMITTED,assertThrows(com.davidrr.security.account.SecurityValidationException.class,()->f.reader().verify(pair.accessToken())).failure());}
                assertEquals(2,f.observe().tokens().size());
            } finally {release.countDown();worker.shutdownNow();assertTrue(worker.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(original,'\0');}
        }
    }
    @Test void t01OriginalBudgetAuthorizesRefresh() { refreshBudgetIdentity(false); }
    @Test void t01SubstitutedBudgetReachesContextAndFailsClosed() { refreshBudgetIdentity(true); }

    private static void refreshBudgetIdentity(boolean substitute) {
        try (var f = wire(fixtureA())) {
            char[] original = login(f);
            try {
                // Setup is complete before installing probes or taking operation deltas.
                var before = f.observe(); var counts = f.counts(); int operations = f.operationObservations().size();
                var entries = new AtomicInteger(); var callbacks = new AtomicInteger();
                var lookups = new AtomicInteger(); var acquired = new AtomicInteger(); var active = new AtomicInteger();
                var comparisons = new AtomicInteger(); var consumes = new AtomicInteger();
                var txRef = new AtomicReference<AuthTransaction>(); var leaseRef = new AtomicReference<AccountIssueLease>();
                var lookupBudget = new AtomicReference<AuthOperationBudget>();
                var originalBudget = new AtomicReference<AuthOperationBudget>();
                var replacement = new AtomicReference<AuthOperationBudget>();
                var observedBudget = new AtomicReference<AuthOperationBudget>();
                var path = new ArrayList<String>();
                var accounts = f.accounts; var store = f.store; var bounded = f.bounded; var units = f.units();
                f.accounts = proxy(AccountIssueStatePort.class, (p, method, args) -> {
                    Object result = call(accounts, method, args); // Genuine provenance, budget and fence validation.
                    if (method.getName().equals("acquire")) {
                        assertSame(txRef.get(), args[0]); assertEquals(f.identity(), args[1]);
                        assertNotNull(result); leaseRef.set((AccountIssueLease) result);
                        acquired.incrementAndGet(); path.add("acquire");
                    } else if (method.getName().equals("requireActive")) {
                        assertSame(txRef.get(), args[0]); assertSame(leaseRef.get(), args[1]);
                        active.incrementAndGet(); path.add("requireActive");
                    }
                    return result;
                });
                f.store = proxy(AtomicRefreshSessionStore.class, (p, method, args) -> {
                    if (method.getName().equals("locateOwner")) {
                        lookups.incrementAndGet(); lookupBudget.set((AuthOperationBudget) args[1]);
                    }
                    return call(store, method, args);
                });
                f.bounded = proxy(BoundedRefreshSessionStore.class, (p, method, args) -> {
                    if (method.getName().equals("consumeAndCreateBounded")) consumes.incrementAndGet();
                    return call(bounded, method, args);
                });
                f.transactionBudgetView = (tx, budget) -> {
                    assertSame(txRef.get(), tx); assertSame(originalBudget.get(), budget);
                    assertEquals(1, acquired.get()); assertEquals(1, active.get());
                    assertEquals(f.policy().securityContextId(), tx.securityContextId());
                    // Record the FIRST getter call: production context() directly inside prepareRefresh().
                    // Later positive-path reads by views/issuer retain the same genuine budget.
                    if (comparisons.get() == 0) {
                        var route = StackWalker.getInstance().walk(frames -> frames
                                .filter(frame -> frame.getClassName().equals(DefaultTransactionalAuthentication.class.getName()))
                                .map(StackWalker.StackFrame::getMethodName).limit(2).toList());
                        assertEquals(List.of("context", "prepareRefresh"), route, "[T01] comparison route not reached");
                        comparisons.incrementAndGet(); path.add("context");
                    } else assertFalse(substitute, "[T01] continued after substituted budget comparison");
                    AuthOperationBudget exposed = substitute ? replacement.get() : budget;
                    if (substitute) assertNotSame(budget, exposed); else assertSame(budget, exposed);
                    observedBudget.set(exposed); return exposed;
                };
                wire(f, new AuthUnitOfWork() {
                    @Override public <T> T committed(AuthOperationBudget budget, java.util.function.Function<AuthTransaction,T> callback) {
                        entries.incrementAndGet(); assertSame(lookupBudget.get(), budget);
                        originalBudget.set(budget);
                        // Different identity, SAME decreasing deadline: this is substitution, not T-02 reset.
                        replacement.set(new AuthOperationBudget() {
                            @Override public Duration remaining() { return budget.remaining(); }
                            @Override public void requireRemaining() { budget.requireRemaining(); }
                        });
                        return units.committed(budget, tx -> {
                            callbacks.incrementAndGet(); txRef.set(tx); return callback.apply(tx);
                        });
                    }
                });
                var result = f.refresh(original); var after = f.observe(); var measured = f.counts();
                assertEquals(operations + 1, f.operationObservations().size(), "[T01] operation retried");
                var operation = f.operationObservations().get(operations);
                assertEquals(f.operationId(), operation.id()); assertEquals(1, operation.callbacks());
                assertEquals(0, operation.attempts()); assertEquals(0, operation.partialAttempts());
                assertEquals(1, entries.get(), "[T01] UoW retried"); assertEquals(1, callbacks.get(), "[T01] callback retried");
                assertEquals(1, lookups.get()); assertEquals(1, acquired.get()); assertEquals(1, active.get());
                assertTrue(comparisons.get() > 0); assertEquals(List.of("acquire", "requireActive", "context"), path.subList(0, 3));
                assertEquals(counts.callbacks() + 1, measured.callbacks());
                assertEquals(counts.earlyPublications(), measured.earlyPublications());
                assertEquals(counts.publications(), measured.publications()); assertEquals(0, operation.publications());
                if (substitute) {
                    denied(result, AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INTEGRITY_FAILURE);
                    assertNotSame(originalBudget.get(), observedBudget.get()); assertSame(replacement.get(), observedBudget.get());
                    assertEquals(1, comparisons.get()); assertEquals(0, consumes.get()); assertEquals(0, operation.consumes());
                    assertEquals(counts.generates(), measured.generates()); assertEquals(counts.signatures(), measured.signatures());
                    assertEquals(counts.commits(), measured.commits()); assertEquals(counts.returned(), measured.returned());
                    assertFalse(operation.ack()); assertFalse(operation.durable());
                    assertEquals(before, after, "[T01] rejection changed complete durable aggregate");
                } else {
                    assertEquals(AuthenticationOutcome.Status.AUTHORIZED, result.status());
                    assertEquals(AuthenticationOutcome.Reason.NONE, result.reason());
                    assertSame(originalBudget.get(), observedBudget.get());
                    assertEquals(1, consumes.get()); assertEquals(1, operation.consumes());
                    assertEquals(counts.generates() + 1, measured.generates()); assertEquals(counts.signatures() + 1, measured.signatures());
                    assertEquals(counts.commits() + 1, measured.commits()); assertEquals(counts.returned() + 1, measured.returned());
                    assertTrue(operation.ack()); assertTrue(operation.durable());
                    try (var pair = result.credentials().orElseThrow()) {
                        assertEquals(f.identity(), f.reader().verify(pair.accessToken()).snapshot().identity());
                        char[] next = pair.refreshToken();
                        try {
                            assertTrue(RefreshClassifier.canonical(next)); assertFalse(Arrays.equals(original, next));
                            var digest = f.secrets().digest(next, f.directBudget()); var parent = before.tokens().keySet().iterator().next();
                            var old = after.tokens().get(parent); var successor = after.tokens().get(digest);
                            assertEquals(2, after.tokens().size()); assertNotNull(successor);
                            assertEquals(RefreshTokenState.ROTATED, old.state()); assertTrue(old.rotatedAt().isPresent());
                            assertEquals(before.tokens().get(parent).expiresAt(), old.expiresAt());
                            assertEquals(RefreshTokenState.ACTIVE, successor.state());
                            assertEquals(old.owner(), successor.owner()); assertEquals(old.revision(), successor.revision());
                            assertEquals(pair.refreshExpiresAt(), successor.expiresAt());
                            assertEquals(List.of(digest), after.successors().get(parent));
                        } finally { Arrays.fill(next, '\0'); }
                        assertEquals(before.lifetimes(), after.lifetimes()); assertEquals(before.accounts(), after.accounts());
                        assertEquals(List.of(AuthenticationEvidence.Event.LOGIN_PREPARED, AuthenticationEvidence.Event.REFRESH_PREPARED), after.evidence());
                        f.publish(result); // Only after the operation's ACK and all pre-publication measurements.
                    }
                    assertEquals(counts.publications() + 1, f.counts().publications());
                    assertEquals(1, f.operationObservations().get(operations).publications());
                }
                System.out.printf("T01 substitute=%s route=acquire>requireActive>context comparisons=%d budgetSame=%s status=%s reason=%s UoW=%d callbacks=%d generates=%d signatures=%d consumes=%d earlyPublications=%d durableUnchanged=%s%n",
                        substitute, comparisons.get(), originalBudget.get() == observedBudget.get(), result.status(), result.reason(),
                        entries.get(), callbacks.get(), measured.generates() - counts.generates(), measured.signatures() - counts.signatures(),
                        consumes.get(), measured.earlyPublications() - counts.earlyPublications(), before.equals(after));
            } finally { Arrays.fill(original, '\0'); }
        }
    }
}
