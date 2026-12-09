package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

/** Logical serialization tests. These do not certify physical database constraints or multinode IO. */
public final class CoordinatorConcurrencyContract {
    private CoordinatorConcurrencyContract() {}
    private static void await(CountDownLatch latch) {
        try { assertTrue(latch.await(5, TimeUnit.SECONDS), "Barrier infrastructure failed"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
    }
    public static <C> void sameDigest(CoordinatorFixture<C> f) throws Exception {
        char[] original = CoordinatorReplayContract.login(f);
        var ready = new CountDownLatch(2); var go = new CountDownLatch(1);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            f.hook(p -> { if (p == CoordinatorFixture.Boundary.ACQUIRE) { ready.countDown(); await(go); } });
            Callable<AuthenticationOutcome> work = () -> {
                var result = f.refresh(original);
                if (result.status() == AuthenticationOutcome.Status.AUTHORIZED) f.publish(result);
                return result;
            };
            var first = workers.submit(work); var second = workers.submit(work);
            await(ready); go.countDown();
            List<AuthenticationOutcome> results = List.of(first.get(8, TimeUnit.SECONDS), second.get(8, TimeUnit.SECONDS));
            assertEquals(1, results.stream().filter(r -> r.status() == AuthenticationOutcome.Status.AUTHORIZED).count(), "[C08] single winner");
            assertEquals(1, results.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED).count(), "[C08] loser must apply ACCOUNT");
            assertEquals(2, f.observe().tokens().size(), "[C08] exactly one successor");
            assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed), "[C08] no resurrection");
            assertEquals(1, f.counts().publications());
            assertTrue(f.operationObservations().stream().allMatch(o -> o.callbacks() <= 1 && (o.publications() == 0 || o.ack())), "[C20] operation-specific ACK");
            results.forEach(r -> r.credentials().ifPresent(AuthorizedCredentials::close));
        } finally { go.countDown(); workers.shutdownNow(); assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS)); Arrays.fill(original, '\0'); }
    }
    public static <C> void duplicateReplay(CoordinatorFixture<C> f) throws Exception {
        char[] original = CoordinatorReplayContract.login(f);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            f.refresh(original).credentials().orElseThrow().close();
            var gate = new CountDownLatch(1);
            Callable<AuthenticationOutcome> work = () -> { await(gate); return f.refresh(original); };
            var a = workers.submit(work); var b = workers.submit(work); gate.countDown();
            var outcomes = List.of(a.get(8, TimeUnit.SECONDS), b.get(8, TimeUnit.SECONDS));
            assertEquals(1, outcomes.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED).count(), "[C11] one replay effect");
            assertEquals(1, outcomes.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_NO_WRITES).count());
            assertEquals(1, f.observe().evidence().stream().filter(e -> e == AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
        } finally { workers.shutdownNow(); assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS)); Arrays.fill(original, '\0'); }
    }
}
