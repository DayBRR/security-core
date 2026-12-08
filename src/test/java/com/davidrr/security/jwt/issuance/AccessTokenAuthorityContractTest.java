package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.transaction.AuthTransactionFixture;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessTokenAuthorityContractTest {
    @Test void B13_fakeRetiredAndCommittingHandlesFailBeforeSigning() {
        try(var f=new IssuerTransactionFixture()) {
            var proof=f.authenticate(); var savedTx=new AtomicReference<AuthTransaction>(); var savedLease=new AtomicReference<AccountIssueLease>();
            f.committed(tx -> {
                var l=f.accounts.acquire(tx,f.alice()); savedTx.set(tx); savedLease.set(l);
                var fake=new AuthTransaction() {
                    public String securityContextId() { throw new AssertionError("Untrusted getter reached"); }
                    public AuthOperationBudget budget() { throw new AssertionError("Untrusted budget reached"); }
                };
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(fake,l,proof)).failure());
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(tx,new AccountIssueLease(){},proof)).failure());
                f.raw.hook(point -> { if(point==AuthTransactionFixture.Boundary.BEFORE_COMMIT)
                    assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(tx,l,proof)).failure()); });
                return null;
            });
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(savedTx.get(),savedLease.get(),proof)).failure());
            assertEquals(0,f.selections.get());
        }
    }
    @Test void B23_refreshConsumeInsertAndLinkFailuresRollbackWholeAggregate() {
        for(var point:List.of(AuthTransactionFixture.Boundary.BEFORE_CONSUME,AuthTransactionFixture.Boundary.AFTER_CONSUME,
                AuthTransactionFixture.Boundary.BEFORE_INSERT,AuthTransactionFixture.Boundary.AFTER_INSERT,
                AuthTransactionFixture.Boundary.BEFORE_LINK,AuthTransactionFixture.Boundary.AFTER_LINK)) {
            try(var f=new IssuerTransactionFixture()) {
                var d=f.seed(1); var before=f.observe(); f.raw.failAt(point);
                assertEquals(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE,assertThrows(AuthTransitionException.class,() -> {
                    var token=f.committed(tx -> { var lease=f.accounts.acquire(tx,f.alice());
                        var t=f.issuer().prepareRefresh(tx,lease,d);
                        assertEquals(ConsumeResult.ROTATED,f.store.consumeAndCreate(tx,lease,new RotationCommand(d,AuthTransactionFixture.digest(2),f.clock.now,f.clock.now.plusSeconds(120))));
                        return t;
                    });
                    f.raw.publish();
                }).failure());
                assertEquals(before,f.observe()); assertEquals(0,f.raw.counts().publications()); assertEquals(1,f.selections.get());
            }
        }
    }
    @Test void B15_refreshExpiryAfterPreparationCannotPublishPreparedResult() {
        try(var f=new IssuerTransactionFixture()) {
            var d=f.seed(1); var before=f.observe();
            assertThrows(AuthStateRejectedException.class,() -> {
                var token=f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); var t=f.issuer().prepareRefresh(tx,l,d);
                    f.clock.now=f.clock.now.plusSeconds(60);
                    assertEquals(ConsumeResult.NOT_CURRENT,f.store.consumeAndCreate(tx,l,new RotationCommand(d,AuthTransactionFixture.digest(2),f.clock.now,f.clock.now.plusSeconds(120))));
                    throw new AuthStateRejectedException();
                }); f.raw.publish();
            });
            assertEquals(before,f.observe()); assertEquals(0,f.raw.counts().publications());
        }
    }
    @Test void B21_B24_budgetAtFlushCommitAndDurableAckHasNoUsefulReturn() {
        for(var boundary:List.of(AuthTransactionFixture.Boundary.FLUSH,AuthTransactionFixture.Boundary.BEFORE_COMMIT,AuthTransactionFixture.Boundary.AFTER_DURABLE_BEFORE_ACK))
            try(var f=new IssuerTransactionFixture()) {
                var proof=f.authenticate(); var budget=f.raw.budget();
                f.raw.hook(p -> { if(p==boundary) budget.elapse(Duration.ofSeconds(11)); });
                var ex=assertThrows(AuthTransitionException.class,() -> {
                    var token=f.committed(budget,tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),proof)); f.raw.publish();
                });
                assertEquals(boundary==AuthTransactionFixture.Boundary.AFTER_DURABLE_BEFORE_ACK?AuthTransitionFailure.COMMIT_UNKNOWN:AuthTransitionFailure.BUDGET_EXHAUSTED,ex.failure());
                assertEquals(0,f.raw.counts().returned()); assertEquals(0,f.raw.counts().publications());
            }
    }
    @Test void R04B02_projectionPreservesEqualityAdvanceRefreshAndProofObsolescence() {
        for(String scheme:List.of("counter-v1","generation-v1")) try(var f=new IssuerTransactionFixture("fixture-context","fixture",scheme,Optional.empty(),37)) {
            var d=f.seed(1); var before=f.observe(); var old=before.accounts().get(f.alice()).revision();
            assertEquals(old,before.tokens().get(d).revision());
            assertEquals(old,f.verifier().verify(f.refresh(d).compactToken()).snapshot().revision());
            var proof=f.authenticate();
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice());
                var next=f.revisions.advance(tx,l,AccountInvalidationCause.LOGOUT_ALL);
                assertNotEquals(old,next); assertEquals(next,f.accounts.requireCurrent(tx,l).revision());
                assertEquals(old,f.store.inspect(tx,l,d).orElseThrow().revision());
                assertThrows(AuthStateRejectedException.class,() -> f.issuer().prepareLogin(tx,l,proof));
                assertThrows(AuthStateRejectedException.class,() -> f.issuer().prepareRefresh(tx,l,d)); return null; });
            var next=f.observe().accounts().get(f.alice()).revision(); assertNotEquals(old,next);
            assertEquals(next,f.verifier().verify(f.login().compactToken()).snapshot().revision());
            var raw=f.raw.observe().accounts().get(AuthTransactionFixture.ALICE).revision();
            assertEquals(next,f.project(raw)); assertEquals(f.project(raw),f.project(raw));
            assertNotEquals(f.project(raw),f.project(f.raw.observe().accounts().get(AuthTransactionFixture.BOB).revision()));
        }
    }
    @Test void B22_ackBarrierPreventsReturnAndPublicationEvenWhenDurable() throws Exception {
        try(var f=new IssuerTransactionFixture()) {
            var durable=new CountDownLatch(1); var ack=new CountDownLatch(1);
            var published=new AtomicInteger(); var prepared=new AtomicReference<PreparedAccessToken>();
            f.raw.hook(point -> { if(point==AuthTransactionFixture.Boundary.AFTER_DURABLE_BEFORE_ACK) {
                durable.countDown(); try { if(!ack.await(5,TimeUnit.SECONDS)) throw new AssertionError("Missing ack release"); }
                catch(InterruptedException e) { Thread.currentThread().interrupt(); throw new AssertionError(e); }
            }});
            var executor=Executors.newSingleThreadExecutor();
            try {
                Future<?> future=executor.submit(() -> {
                    var p=f.authenticate();
                    var token=f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice());
                        var t=f.issuer().prepareLogin(tx,l,p); prepared.set(t);
                        f.store.create(tx,l,new NewRefreshSession(AuthTransactionFixture.digest(5),f.clock.now,f.clock.now.plusSeconds(60))); return t; });
                    assertTrue(token.expiresAt().isAfter(f.clock.now)); published.incrementAndGet();
                });
                assertTrue(durable.await(5,TimeUnit.SECONDS)); assertNotNull(prepared.get());
                assertEquals(1,f.observe().tokens().size()); assertEquals(0,published.get());
                assertEquals(0,f.raw.counts().returned()); assertFalse(future.isDone());
                ack.countDown(); future.get(5,TimeUnit.SECONDS); assertEquals(1,published.get());
            } finally { ack.countDown(); executor.shutdownNow(); assertTrue(executor.awaitTermination(5,TimeUnit.SECONDS)); }
        }
    }
    @Test void B22_negativeHarnessDetectsActualCallbackPublication() {
        try(var f=new IssuerTransactionFixture()) {
            var sink=new PublicationObserver(f); var p=f.authenticate();
            assertThrows(AssertionError.class,() -> f.committed(tx -> {
                var token=f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p);
                sink.deliver(token); return token; // intentionally defective callback
            }));
            assertEquals(1,sink.premature); assertEquals(0,sink.delivered);
            assertEquals(0,f.raw.counts().returned()); assertEquals(0,f.raw.counts().commits());
        }
    }
    /** Test-only sink: observes the call boundary; cannot stop a malicious production callback. */
    private static final class PublicationObserver {
        final IssuerTransactionFixture f;
        boolean confirmed, failTransport;
        int premature, delivered, expired;
        PublicationObserver(IssuerTransactionFixture f) { this.f=f; }
        void deliver(PreparedAccessToken token) {
            if(!confirmed) { premature++; throw new AssertionError("Premature publication observed"); }
            if(!token.expiresAt().isAfter(f.clock.instant())) { expired++; return; }
            if(failTransport) throw new IllegalStateException("Synthetic transport failure");
            delivered++;
        }
    }
    @Test void B23_B24_rollbackAndBothUnknownOutcomesNeverPublishAndRetireProofs() {
        for(var mode:List.of(AuthTransactionFixture.CommitMode.ROLLBACK,AuthTransactionFixture.CommitMode.UNKNOWN_NOT_DURABLE,AuthTransactionFixture.CommitMode.UNKNOWN_DURABLE)) {
            try(var f=new IssuerTransactionFixture()) {
                var p=f.authenticate(); var before=f.observe(); f.raw.commitMode(mode);
                var ex=assertThrows(AuthTransitionException.class,() -> {
                    var t=f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); var token=f.issuer().prepareLogin(tx,l,p);
                        f.store.create(tx,l,new NewRefreshSession(AuthTransactionFixture.digest(9),f.clock.now,f.clock.now.plusSeconds(60)));
                        f.raw.mandatoryEvidence(f.transactions.get(tx)); return token; });
                    assertNotNull(t); f.raw.publish();
                });
                assertEquals(mode==AuthTransactionFixture.CommitMode.ROLLBACK?AuthTransitionFailure.ROLLBACK_CONFIRMED:AuthTransitionFailure.COMMIT_UNKNOWN,ex.failure());
                assertEquals(0,f.raw.counts().returned()); assertEquals(0,f.raw.counts().publications());
                if(mode==AuthTransactionFixture.CommitMode.UNKNOWN_DURABLE) { assertEquals(1,f.observe().tokens().size()); assertEquals(1,f.observe().evidence()); }
                else assertEquals(before,f.observe());
                f.raw.commitMode(AuthTransactionFixture.CommitMode.CONFIRMED);
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
            }
        }
    }
    @Test void B23_everyMandatoryWriteFailureRollsBackPreparedResult() {
        for(var point:List.of(AuthTransactionFixture.Boundary.BEFORE_CREATE,AuthTransactionFixture.Boundary.AFTER_CREATE,
                AuthTransactionFixture.Boundary.BEFORE_EVIDENCE,AuthTransactionFixture.Boundary.AFTER_EVIDENCE,AuthTransactionFixture.Boundary.FLUSH,AuthTransactionFixture.Boundary.BEFORE_COMMIT)) {
            try(var f=new IssuerTransactionFixture()) {
                var before=f.observe(); var p=f.authenticate(); f.raw.failAt(point);
                assertEquals(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE,assertThrows(AuthTransitionException.class,() -> {
                    var t=f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); var token=f.issuer().prepareLogin(tx,l,p);
                        f.store.create(tx,l,new NewRefreshSession(AuthTransactionFixture.digest(1),f.clock.now,f.clock.now.plusSeconds(60)));
                        f.raw.mandatoryEvidence(f.transactions.get(tx)); return token; });
                    f.raw.publish();
                }).failure());
                assertEquals(before,f.observe()); assertEquals(0,f.raw.counts().publications()); assertEquals(0,f.raw.counts().returned());
            }
        }
    }
    @Test void B25_confirmedExpiryAndSinkFailureNeverPretendRollback() {
        try(var f=new IssuerTransactionFixture()) {
            f.raw.hook(p -> { if(p==AuthTransactionFixture.Boundary.AFTER_ACK) f.clock.now=f.clock.now.plusSeconds(37); });
            var proof=f.authenticate();
            var t=f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); var token=f.issuer().prepareLogin(tx,l,proof);
                f.store.create(tx,l,new NewRefreshSession(AuthTransactionFixture.digest(1),f.clock.now,f.clock.now.plusSeconds(60))); return token; });
            var sink=new PublicationObserver(f); sink.confirmed=true; sink.deliver(t);
            assertEquals(1,sink.expired); assertEquals(0,sink.delivered);
            assertFalse(t.expiresAt().isAfter(f.clock.now)); assertEquals(1,f.observe().tokens().size()); assertEquals(0,f.raw.counts().publications());
            f.clock.now=t.issuedAt(); sink.failTransport=true;
            assertThrows(IllegalStateException.class,() -> sink.deliver(t));
            assertEquals(1,f.raw.counts().commits()); assertEquals(1,f.observe().tokens().size());
        }
    }
    @Test void B12_B13_crossThreadFenceAndCommittingCapabilitiesRejected() throws Exception {
        try(var f=new IssuerTransactionFixture()) {
            var proof=f.authenticate(); var executor=Executors.newSingleThreadExecutor();
            try {
                var failure=executor.submit(() -> assertThrows(AuthTransitionException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),proof)))).get(5,TimeUnit.SECONDS);
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,failure.failure());
            } finally { executor.shutdownNow(); }
            f.committed(tx -> { var l=f.accounts.acquire(tx,f.alice()); f.raw.invalidateFence(l);
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.issuer().prepareLogin(tx,l,proof)).failure()); return null; });
            assertEquals(0,f.selections.get());
        }
    }
}
