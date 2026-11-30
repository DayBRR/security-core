package com.davidrr.security.contract.transaction;

import com.davidrr.security.auth.transaction.*;
import java.time.Duration;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Reusable A01-A04/A16 and U01/U03/U05/U06 source scenarios. Infrastructure failures propagate. */
public final class AuthUnitOfWorkContract {
    private AuthUnitOfWorkContract() {}
    static void await(CountDownLatch latch) {
        try { if (!latch.await(5, TimeUnit.SECONDS)) throw new IllegalStateException("TCK barrier timeout"); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IllegalStateException("TCK interrupted",e); }
    }
    static <T> T get(Future<T> future) {
        try { return future.get(6, TimeUnit.SECONDS); }
        catch (ExecutionException e) {
            if (e.getCause() instanceof AssertionError a) throw a;
            if (e.getCause() instanceof RuntimeException r) throw r;
            throw new IllegalStateException("TCK worker failed",e.getCause());
        } catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IllegalStateException(e); }
        catch (TimeoutException e) { throw new IllegalStateException("TCK worker timeout",e); }
    }
    static void stop(ExecutorService executor) {
        executor.shutdownNow();
        try { if (!executor.awaitTermination(5, TimeUnit.SECONDS)) throw new IllegalStateException("TCK worker leaked"); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); throw new IllegalStateException(e); }
    }
    static AuthTransitionException failure(AuthTransitionFailure expected, org.junit.jupiter.api.function.Executable operation) {
        AuthTransitionException failure = assertThrows(AuthTransitionException.class, operation);
        assertEquals(expected, failure.failure()); return failure;
    }
    public static void confirmedOnlyAfterAck(AuthTransactionFixture f) {
        f.login(ALICE,digest(1)); Observation before = f.observe(); Counts counts = f.counts();
        CountDownLatch waiting = new CountDownLatch(1), ack = new CountDownLatch(1);
        f.hook(point -> {
            if (point == Boundary.BEFORE_COMMIT) assertEquals(before, f.observe(), "[A01] no uncommitted writes visible");
            if (point == Boundary.AFTER_DURABLE_BEFORE_ACK) { waiting.countDown(); await(ack); }
        });
        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<ConsumeResult> result = executor.submit(() -> { var value = f.rotate(digest(1),digest(2)); f.publish(); return value; });
        try {
            await(waiting);
            assertFalse(result.isDone(), "[A01] caller returned before ack");
            assertEquals(counts.returned(), f.counts().returned(), "[A01] useful return before ack");
            assertEquals(counts.publications(), f.counts().publications(), "[A01] publication before ack");
            assertEquals(RefreshTokenState.ROTATED,f.observe().tokens().get(digest(1)).state());
            assertEquals(1, f.observe().successors().get(digest(1)).size());
            ack.countDown(); assertEquals(ConsumeResult.ROTATED,get(result));
            assertEquals(counts.publications()+1,f.counts().publications());
            assertEquals(counts.callbacks()+1,f.counts().callbacks());
        } finally { ack.countDown(); stop(executor); f.hook(p -> {}); }
    }
    public static void rollbackRotation(AuthTransactionFixture f, Boundary point) {
        f.login(ALICE,digest(1)); Observation before = f.observe(); int published = f.counts().publications();
        f.failAt(point);
        failure(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE, () -> f.units().committed(f.budget(), tx -> {
            var lease = f.accounts().acquire(tx, ALICE);
            f.store().consumeAndCreate(tx,lease,new RotationCommand(digest(1),digest(2),NOW.plusSeconds(1),NOW.plusSeconds(120)));
            f.sign(tx); f.mandatoryEvidence(tx); return "synthetic-pair";
        }));
        assertEquals(before,f.observe(),"[A02] all rotation resources rolled back");
        assertEquals(published,f.counts().publications()); f.failAt(null);
        assertEquals(ConsumeResult.ROTATED,f.rotate(digest(1),digest(2)));
    }
    public static void unknown(AuthTransactionFixture f, CommitMode mode) {
        f.login(ALICE,digest(1)); Observation before = f.observe(); Counts counts = f.counts();
        AtomicReference<AuthTransaction> transaction = new AtomicReference<>();
        AtomicReference<AccountIssueLease> lease = new AtomicReference<>();
        CredentialIssueProof proof = f.authenticate(ALICE);
        f.commitMode(mode);
        AuthTransitionFailure expected = mode == CommitMode.ROLLBACK ? AuthTransitionFailure.ROLLBACK_CONFIRMED : AuthTransitionFailure.COMMIT_UNKNOWN;
        failure(expected, () -> f.units().committed(f.budget(), tx -> {
            transaction.set(tx); lease.set(f.accounts().acquire(tx,ALICE));
            f.credentials().requireCurrent(tx,lease.get(),proof);
            f.store().consumeAndCreate(tx,lease.get(),new RotationCommand(digest(1),digest(2),NOW.plusSeconds(1),NOW.plusSeconds(120)));
            return "pair";
        }));
        assertEquals(counts.callbacks()+1,f.counts().callbacks(),"[A03] no retry");
        assertEquals(counts.publications(),f.counts().publications()); assertEquals(counts.returned(),f.counts().returned());
        if (mode == CommitMode.UNKNOWN_DURABLE) {
            assertEquals(RefreshTokenState.ROTATED,f.observe().tokens().get(digest(1)).state());
            assertEquals(1,f.observe().successors().get(digest(1)).size());
        } else assertEquals(before,f.observe());
        failure(AuthTransitionFailure.INVALID_CAPABILITY, () -> f.accounts().requireActive(transaction.get(),lease.get()));
        failure(AuthTransitionFailure.INVALID_CAPABILITY, () -> f.credentials().identity(proof));
        f.commitMode(CommitMode.CONFIRMED);
    }
    public static void boundaries(AuthTransactionFixture f) {
        Observation before = f.observe(); Counts initial = f.counts();
        f.ambient(() -> failure(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION,
                () -> f.units().committed(f.budget(), tx -> fail("ambient callback invoked"))));
        assertEquals(initial.callbacks(), f.counts().callbacks());
        f.units().committed(f.budget(), tx -> {
            failure(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION,
                    () -> f.units().committed(f.budget(), nested -> fail("nested callback invoked")));
            return null;
        });
        assertEquals(initial.callbacks()+1,f.counts().callbacks()); assertEquals(before,f.observe());
        RuntimeException sentinel = new IllegalStateException("synthetic callback failure");
        assertSame(sentinel,assertThrows(IllegalStateException.class, () -> f.units().committed(f.budget(), tx -> {
            f.store().create(tx,f.accounts().acquire(tx,ALICE),new NewRefreshSession(digest(1),NOW,NOW.plusSeconds(60)));
            throw sentinel;
        })));
        assertEquals(before,f.observe());
        AtomicReference<AuthTransaction> retired = new AtomicReference<>(); AtomicReference<AccountIssueLease> lease = new AtomicReference<>();
        f.units().committed(f.budget(),tx -> { retired.set(tx); lease.set(f.accounts().acquire(tx,ALICE)); return null; });
        failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> f.accounts().requireCurrent(retired.get(),lease.get()));
        // COMMITTING is not ACTIVE, even while the adapter is completing the commit.
        AtomicBoolean checked = new AtomicBoolean();
        f.hook(point -> { if (point == Boundary.BEFORE_COMMIT) {
            failure(AuthTransitionFailure.INVALID_CAPABILITY, () -> f.accounts().requireActive(retired.get(),lease.get())); checked.set(true);
        }});
        f.units().committed(f.budget(),tx -> { retired.set(tx); lease.set(f.accounts().acquire(tx,ALICE)); return null; });
        assertTrue(checked.get()); f.hook(p -> {});
    }
    public static void budget(AuthTransactionFixture f, Boundary boundary) {
        Budget budget = f.budget(); Duration first = budget.remaining();
        budget.elapse(Duration.ofMillis(1)); assertTrue(budget.remaining().compareTo(first)<0);
        Observation before = f.observe(); Counts counts = f.counts();
        if (boundary == null) budget.elapse(Duration.ofSeconds(20));
        else f.hook(p -> { if (p == boundary) budget.elapse(Duration.ofSeconds(20)); });
        failure(boundary == Boundary.AFTER_DURABLE_BEFORE_ACK ? AuthTransitionFailure.COMMIT_UNKNOWN : AuthTransitionFailure.BUDGET_EXHAUSTED,
                () -> f.units().committed(budget,tx -> {
                    assertSame(budget,tx.budget());
                    f.store().create(tx,f.accounts().acquire(tx,ALICE),new NewRefreshSession(digest(1),NOW,NOW.plusSeconds(60))); return "pair";
                }));
        if (boundary != Boundary.AFTER_DURABLE_BEFORE_ACK) assertEquals(before,f.observe());
        if (boundary == null || boundary == Boundary.POOL || boundary == Boundary.LOCK) assertEquals(counts.callbacks(),f.counts().callbacks());
        assertEquals(counts.publications(),f.counts().publications()); f.hook(p -> {});
        // A fresh independent operation proves synthetic lock/resources were released, not resumed work.
        f.units().committed(f.budget(),tx -> null);
    }
}
