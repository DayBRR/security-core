package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** P01-P08 exercise the actual proof registry through binding AND the real access issuer.
 * No reflection, wrapper flags, expire-as-cancel or modified historical fixtures.
 */
public final class CredentialProofRetirementContract {
    private CredentialProofRetirementContract() {}

    public static void invalid(String invariant, Runnable action) {
        var failure = assertThrows(AuthTransitionException.class, action::run, invariant);
        assertEquals(AuthTransitionFailure.INVALID_CAPABILITY, failure.failure(), invariant);
    }
    public static <C> void available(CoordinatorFixture<C> f) {
        var attempt = f.verifier().verify(f.good(), f.directBudget()); var proof = attempt.proof();
        attempt.close(); attempt.close();
        invalid("[P01] captured proof retained authority", () -> f.binding().identity(proof));
        assertThrows(IllegalStateException.class, attempt::proof);
        probes(f, proof, "[P01]");
        assertTrue(f.observe().tokens().isEmpty()); assertEquals(0, f.counts().signatures());
    }
    public static <C> void probes(CoordinatorFixture<C> f, CredentialIssueProof proof, String tag) {
        f.units().committed(f.directBudget(), tx -> {
            var lease = f.accounts().acquire(tx, f.identity());
            invalid(tag + " binding accepted retired proof", () -> f.binding().requireCurrent(tx, lease, proof));
            invalid(tag + " issuer accepted retired proof", () -> f.issuer().prepareLogin(tx, lease, proof)); return null;
        });
    }
    public static <C> void failedVerify(CoordinatorFixture<C> f) {
        f.failAt(Boundary.VERIFIED);
        assertThrows(AuthTransitionException.class, () -> f.verifier().verify(f.good(), f.directBudget()));
        f.failAt(null);
        var captured = f.capturedProof(); assertNotNull(captured);
        invalid("[P03] verify failure orphaned proof", () -> f.binding().identity(captured));
        probes(f, captured, "[P03]"); assertEquals(0, f.counts().signatures());
    }
    public static <C> void boundRetired(CoordinatorFixture<C> f, CommitMode mode, boolean callbackFailure) {
        var attempt = f.verifier().verify(f.good(), f.directBudget()); var proof = attempt.proof();
        f.commitMode(mode);
        Runnable work = () -> f.units().committed(f.directBudget(), tx -> {
            var lease = f.accounts().acquire(tx, f.identity());
            f.binding().requireCurrent(tx, lease, proof);
            if (callbackFailure) throw new AuthStateRejectedException();
            return null;
        });
        if (callbackFailure) assertThrows(AuthStateRejectedException.class, work::run);
        else if (mode == CommitMode.CONFIRMED) work.run();
        else {
            var failure = assertThrows(AuthTransitionException.class, work::run);
            assertEquals(mode == CommitMode.ROLLBACK ? AuthTransitionFailure.ROLLBACK_CONFIRMED : AuthTransitionFailure.COMMIT_UNKNOWN, failure.failure());
        }
        f.commitMode(CommitMode.CONFIRMED);
        // Check before Attempt.close: detects a UoW that resurrects its BOUND registry entries.
        invalid("[P04] UoW revived bound proof", () -> f.binding().identity(proof));
        attempt.close(); attempt.close(); probes(f, proof, "[P04]");
    }
    public static <C> void cancellationRace(CoordinatorFixture<C> f, boolean bindFirst) {
        CountDownLatch ready = new CountDownLatch(1), cancelled = new CountDownLatch(1);
        AtomicReference<LoginCredentialVerifier.Attempt> handle = new AtomicReference<>();
        ExecutorService worker = Executors.newSingleThreadExecutor();
        Future<?> future = worker.submit(() -> {
            var attempt = f.verifier().verify(f.good(), f.directBudget()); var proof = attempt.proof(); handle.set(attempt);
            if (bindFirst) f.units().committed(f.directBudget(), tx -> {
                var lease = f.accounts().acquire(tx, f.identity()); f.binding().requireCurrent(tx, lease, proof);
                ready.countDown(); await(cancelled);
                invalid("[P05] cancellation lost against binding", () -> f.binding().requireCurrent(tx, lease, proof));
                invalid("[P05] issuer reused cancelled bound proof", () -> f.issuer().prepareLogin(tx, lease, proof)); return null;
            });
            else {
                ready.countDown(); await(cancelled);
                invalid("[P05] available cancellation not visible to owner", () -> f.binding().identity(proof));
                probes(f, proof, "[P05]");
            }
            attempt.close();
        });
        try { await(ready); handle.get().close(); cancelled.countDown(); finish(future); }
        finally { cancelled.countDown(); worker.shutdownNow(); terminated(worker); }
        assertEquals(0, f.counts().signatures()); assertTrue(f.observe().tokens().isEmpty());
    }
    public static <C> void closedDuringActiveUnit(CoordinatorFixture<C> f) {
        var before = f.observe();
        f.hook(point -> { if (point == Boundary.AFTER_EVIDENCE) f.capturedAttempt().close(); });
        var outcome = f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, outcome.status());
        assertEquals(AuthenticationOutcome.Reason.INVALID_CAPABILITY, outcome.reason());
        assertTrue(outcome.credentials().isEmpty()); assertEquals(before, f.observe(), "[P06] early close must roll back");
    }
    public static <C> void independentAttempts(CoordinatorFixture<C> f) {
        var first = f.verifier().verify(f.good(), f.directBudget()); var one = first.proof();
        var second = f.verifier().verify(f.good(), f.directBudget()); var two = second.proof();
        first.close(); invalid("[P07] first proof still active", () -> f.binding().identity(one));
        assertEquals(f.identity(), f.binding().identity(two), "[P07] cancelling first damaged second");
        second.close(); invalid("[P07] second proof still active", () -> f.binding().identity(two));
    }
    public static void await(CountDownLatch latch) {
        try { if (!latch.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("TCK barrier timeout"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IllegalStateException("TCK interrupted"); }
    }
    public static void finish(Future<?> future) {
        try { future.get(6, TimeUnit.SECONDS); }
        catch (ExecutionException failure) {
            if (failure.getCause() instanceof AssertionError assertion) throw assertion;
            if (failure.getCause() instanceof RuntimeException runtime) throw runtime;
            throw new IllegalStateException("TCK worker failed");
        } catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IllegalStateException("TCK interrupted"); }
        catch (TimeoutException timeout) { throw new IllegalStateException("TCK worker timeout"); }
    }
    private static void terminated(ExecutorService worker) {
        try { if (!worker.awaitTermination(5, TimeUnit.SECONDS)) throw new IllegalStateException("TCK worker survived"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IllegalStateException("TCK interrupted"); }
    }

    /** P02: close remains local even when no transaction can start or no budget remains. */
    public static <C> void beforeUnitAndExhausted(CoordinatorFixture<C> f, boolean exhausted) {
        f.hook(p->{if(exhausted && p==Boundary.VERIFIED)f.exhaust();});
        if(!exhausted)f.failAt(Boundary.POOL);
        var before=f.observe();var result=f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,result.status(),"[P02] pre-binding rejection");
        assertEquals(exhausted?AuthenticationOutcome.Reason.BUDGET_EXHAUSTED:AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE,result.reason());
        assertTrue(result.credentials().isEmpty());assertEquals(before,f.observe());
        invalid("[P02] pre-unit cancellation",()->f.binding().identity(f.capturedProof()));
    }
    public static <A,B> void foreignProof(CoordinatorFixture<A> a,CoordinatorFixture<B> b) {
        var first=a.verifier().verify(a.good(),a.directBudget());var second=b.verifier().verify(b.good(),b.directBudget());
        try {
            var foreign=first.proof();invalid("[P07] foreign registry",()->b.binding().identity(foreign));
            b.units().committed(b.directBudget(),tx->{var lease=b.accounts().acquire(tx,b.identity());
                invalid("[P07] foreign issuer",()->b.issuer().prepareLogin(tx,lease,foreign));return null;});
            first.close();assertEquals(b.identity(),b.binding().identity(second.proof()),"[P07] independent cancellation");
        } finally {first.close();second.close();}
    }


    public static <C> void failureBeforeBinding(CoordinatorFixture<C> f,Boundary boundary) {
        f.failAt(boundary);var before=f.observe();var result=f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,result.status(),"[P02] failure before binding");
        assertEquals(AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE,result.reason());assertTrue(result.credentials().isEmpty());assertEquals(before,f.observe());
        invalid("[P02] reference survived pre-binding failure",()->f.binding().identity(f.capturedProof()));
    }
    public static <C> void ambientCancellation(CoordinatorFixture<C> f) {
        var before=f.observe();int callbacks=f.counts().callbacks();
        f.ambient(()->{var result=f.login(f.good());assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,result.status());assertEquals(AuthenticationOutcome.Reason.INCOMPATIBLE_TRANSACTION,result.reason());assertTrue(result.credentials().isEmpty());});
        assertEquals(callbacks,f.counts().callbacks());assertEquals(before,f.observe());invalid("[P02] ambient rejected but proof retained",()->f.binding().identity(f.capturedProof()));
    }

}
