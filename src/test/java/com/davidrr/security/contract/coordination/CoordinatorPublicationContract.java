package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import java.time.Duration;
import java.util.concurrent.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.contract.coordination.CredentialProofRetirementContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** Login and refresh C13/C15-C20 contracts. The delivery ledger observes calls independently of store
 * writes. The durable observer reads one coherent committed aggregate, never a pending tx map.
 */
public final class CoordinatorPublicationContract {
    private CoordinatorPublicationContract() {}
    public static <C> void refreshDestination(CoordinatorFixture<C> f, CommitMode mode) {
        char[] original = CoordinatorReplayContract.login(f);
        try {
            var before = f.observe(); int callbacks = f.counts().callbacks();
            f.commitMode(mode); var result = f.refresh(original);
            var expected = switch (mode) {
                case CONFIRMED -> AuthenticationOutcome.Status.AUTHORIZED;
                case ROLLBACK -> AuthenticationOutcome.Status.ROLLBACK_CONFIRMED;
                default -> AuthenticationOutcome.Status.COMMIT_UNKNOWN;
            };
            assertEquals(expected, result.status(), "[C17] refresh commit destination");
            assertEquals(callbacks + 1, f.counts().callbacks(), "[C17] callback retry");
            if (mode == CommitMode.CONFIRMED || mode == CommitMode.UNKNOWN_DURABLE) assertNotEquals(before, f.observe());
            else assertEquals(before, f.observe());
            if (mode == CommitMode.CONFIRMED) { f.publish(result); result.credentials().orElseThrow().close(); }
            else assertTrue(result.credentials().isEmpty());
        } finally { java.util.Arrays.fill(original, '\0'); }
    }
    public static <C> void refreshAckBarrier(CoordinatorFixture<C> f) throws Exception {
        char[] original = CoordinatorReplayContract.login(f);
        CountDownLatch durable = new CountDownLatch(1), ack = new CountDownLatch(1);
        ExecutorService worker = Executors.newSingleThreadExecutor();
        try {
            f.hook(p -> { if (p == Boundary.AFTER_DURABLE_BEFORE_ACK) {
                durable.countDown(); try { assertTrue(ack.await(5, TimeUnit.SECONDS), "ACK barrier infrastructure failed"); }
                catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
            }});
            Future<AuthenticationOutcome> pending = worker.submit(() -> {
                var result = f.refresh(original); f.publish(result); return result;
            });
            assertTrue(durable.await(5,TimeUnit.SECONDS)); assertFalse(pending.isDone(), "[C20] return before ACK");
            assertEquals(0, f.counts().publications());
            assertEquals(2, f.observe().tokens().size());
            ack.countDown(); var result = pending.get(5,TimeUnit.SECONDS);
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status()); result.credentials().orElseThrow().close();
            assertTrue(f.operationObservations().stream().allMatch(o -> o.publications() == 0 || o.ack()), "[C20] wrong operation ACK");
        } finally { ack.countDown(); worker.shutdownNow(); assertTrue(worker.awaitTermination(5,TimeUnit.SECONDS)); java.util.Arrays.fill(original,'\0'); }
    }
    public static <C> void ackBarrier(CoordinatorFixture<C> f) {
        var before = f.observe(); CountDownLatch durable = new CountDownLatch(1), ack = new CountDownLatch(1);
        f.hook(point -> {
            if (point == Boundary.BEFORE_COMMIT) assertEquals(before, f.observe(), "[C20] uncommitted aggregate visible");
            if (point == Boundary.AFTER_DURABLE_BEFORE_ACK) { durable.countDown(); await(ack); }
        });
        ExecutorService worker = Executors.newSingleThreadExecutor();
        Future<?> result = worker.submit(() -> {
            var outcome = f.login(f.good());
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED, outcome.status());
            try (var pair = outcome.credentials().orElseThrow()) { f.publish(outcome); }
        });
        try {
            await(durable); assertFalse(result.isDone(), "[C20] login returned before ACK");
            assertEquals(0, f.counts().returned()); assertEquals(0, f.counts().publications());
            assertEquals(1, f.observe().tokens().size()); assertEquals(1, f.observe().lifetimes().size());
            assertEquals(1, f.observe().evidence().size());
            ack.countDown(); finish(result); assertEquals(1, f.counts().publications());
            assertEquals(1, f.counts().callbacks()); assertEquals(0, f.counts().earlyPublications());
        } finally {
            ack.countDown(); worker.shutdownNow();
            try { assertTrue(worker.awaitTermination(5, TimeUnit.SECONDS)); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new IllegalStateException("TCK interrupted"); }
        }
    }
    public static <C> void destination(CoordinatorFixture<C> f, CommitMode mode) {
        var before = f.observe(); f.commitMode(mode);
        var outcome = f.login(f.good());
        assertEquals(mode == CommitMode.ROLLBACK ? AuthenticationOutcome.Status.ROLLBACK_CONFIRMED : AuthenticationOutcome.Status.COMMIT_UNKNOWN, outcome.status(), "[C17] unknown destination");
        assertEquals(AuthenticationOutcome.Reason.UNEXPECTED, outcome.reason());
        assertTrue(outcome.credentials().isEmpty()); assertEquals(1, f.counts().callbacks());
        assertEquals(0, f.counts().returned()); assertEquals(0, f.counts().publications());
        if (mode == CommitMode.UNKNOWN_DURABLE) {
            assertEquals(1, f.observe().tokens().size()); assertEquals(1, f.observe().lifetimes().size());
            assertEquals(1, f.observe().evidence().size());
        } else assertEquals(before, f.observe(), "[C16] aggregate rollback");
        invalid("[C17] proof survived unknown/rollback", () -> f.binding().identity(f.capturedProof()));
    }
    public static <C> void mandatoryFailure(CoordinatorFixture<C> f, Boundary point) {
        var before = f.observe(); f.failAt(point);
        var outcome = f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, outcome.status());
        assertEquals(AuthenticationOutcome.Reason.DEPENDENCY_UNAVAILABLE, outcome.reason());
        assertTrue(outcome.credentials().isEmpty()); assertEquals(before, f.observe(), "[C15] partial durable login");
        assertEquals(0, f.counts().publications()); assertEquals(1, f.counts().callbacks());
        invalid("[C16] proof survived failed login", () -> f.binding().identity(f.capturedProof()));
    }
    public static <C> void postAckBudget(CoordinatorFixture<C> f) {
        f.hook(point -> { if (point == Boundary.AFTER_ACK) f.exhaust(); });
        var outcome = f.login(f.good());
        assertEquals(AuthenticationOutcome.Status.FAILED_AFTER_COMMIT, outcome.status());
        assertEquals(AuthenticationOutcome.Reason.BUDGET_EXHAUSTED, outcome.reason());
        assertTrue(outcome.credentials().isEmpty()); assertEquals(1, f.counts().commits());
        assertEquals(1, f.observe().evidence().size()); assertEquals(0, f.counts().publications());
    }

    /** Known ACK is independent of durable data; errors after it cannot invent UNKNOWN. */
    public static <C> void postAckFailure(CoordinatorFixture<C> f,boolean refresh,boolean budget) {
        char[] original=refresh?CoordinatorReplayContract.login(f):null;
        try {
            f.hook(p->{if(p==Boundary.AFTER_ACK) {if(budget)f.exhaust();else throw new IllegalStateException("synthetic local fault");}});
            var result=refresh?f.refresh(original):f.login(f.good());
            assertEquals(AuthenticationOutcome.Status.FAILED_AFTER_COMMIT,result.status(),"[C19] confirmed ACK must stay known");
            assertTrue(result.credentials().isEmpty());
            var op=f.operationObservations().stream().filter(o->o.id()==f.operationId()).findFirst().orElseThrow();
            assertTrue(op.ack(),"[C20] own ACK");assertTrue(op.durable());assertEquals(1,op.callbacks());assertEquals(0,op.publications());
        } finally {if(original!=null)java.util.Arrays.fill(original,'\0');}
    }
    public static <C> void sensitivePair(CoordinatorFixture<C> f) {
        var result=f.login(f.good());assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());
        var pair=result.credentials().orElseThrow();char[] copy=pair.refreshToken(),second=pair.refreshToken();
        try {
            assertNotSame(copy,second);assertArrayEquals(copy,second,"[C25] defensive copies");copy[0]=copy[0]=='A'?'B':'A';
            char[] third=pair.refreshToken();try{assertArrayEquals(second,third);}finally{java.util.Arrays.fill(third,'\0');}
            assertFalse(pair.toString().contains(pair.accessToken()),"[C26] JWT in representation");
            f.publish(result);pair.close();pair.close();
            assertThrows(IllegalStateException.class,pair::accessToken);assertThrows(IllegalStateException.class,pair::refreshToken);
            assertFalse(result.toString().contains(new String(second)),"[C25] refresh in outcome");
        } finally {pair.close();java.util.Arrays.fill(copy,'\0');java.util.Arrays.fill(second,'\0');}
    }

}
