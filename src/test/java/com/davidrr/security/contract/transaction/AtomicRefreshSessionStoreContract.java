package com.davidrr.security.contract.transaction;

import com.davidrr.security.auth.transaction.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static com.davidrr.security.contract.transaction.AuthUnitOfWorkContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** Reusable A08-A10/A13/A15/A17 and U07, with durable aggregate assertions. */
public final class AtomicRefreshSessionStoreContract {
    private AtomicRefreshSessionStoreContract() {}
    public static void creation(AuthTransactionFixture f) {
        SessionId one = f.login(ALICE,digest(1)), two = f.login(ALICE,digest(2));
        assertNotEquals(one,two); assertEquals(2,f.observe().sessions().size());
        Observation before = f.observe();
        failure(AuthTransitionFailure.INTEGRITY_FAILURE,()-> f.login(ALICE,digest(1)));
        assertEquals(before,f.observe());
        for (RefreshTokenView v : f.observe().tokens().values()) {
            assertEquals(ALICE,v.owner().identity()); assertEquals(before.accounts().get(ALICE).revision(),v.revision());
        }
        assertTrue(f.store().locateOwner(digest(99),f.budget()).isEmpty());
        f.units().committed(f.budget(),tx -> {
            assertTrue(f.store().inspect(tx,f.accounts().acquire(tx,BOB),digest(1)).isEmpty()); return null;
        });
        assertEquals(before,f.observe());
    }
    public static void consumePreconditions(AuthTransactionFixture f) {
        SessionId id = f.login(ALICE,digest(1)); f.login(BOB,digest(8)); Observation initial = f.observe();
        f.units().committed(f.budget(),tx -> {
            var alice = f.accounts().acquire(tx,ALICE); var bob = f.accounts().acquire(tx,BOB);
            for (Instant now : List.of(NOW.plusSeconds(60),NOW.plusSeconds(61)))
                assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,alice,new RotationCommand(digest(1),digest(2),now,now.plusSeconds(60))));
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,bob,new RotationCommand(digest(1),digest(2),NOW,NOW.plusSeconds(60))));
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,alice,new RotationCommand(digest(99),digest(2),NOW,NOW.plusSeconds(60))));
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,alice,new RotationCommand(digest(8),digest(2),NOW,NOW.plusSeconds(60))));
            return null;
        });
        assertEquals(initial,f.observe());
        failure(AuthTransitionFailure.INTEGRITY_FAILURE,()-> f.rotate(digest(1),digest(8)));
        assertEquals(initial,f.observe());
        assertEquals(ConsumeResult.ROTATED,f.rotate(digest(1),digest(2)));
        Observation rotated = f.observe();
        assertEquals(id,rotated.tokens().get(digest(2)).owner().sessionId());
        assertEquals(NOW.plusSeconds(120),rotated.tokens().get(digest(2)).expiresAt());
        assertEquals(Optional.of(NOW.plusSeconds(1)),rotated.tokens().get(digest(1)).rotatedAt());
        assertEquals(ConsumeResult.NOT_CURRENT,f.rotate(digest(1),digest(3))); assertEquals(rotated,f.observe());
        f.units().committed(f.budget(),tx -> {
            f.revisions().advance(tx,f.accounts().acquire(tx,ALICE),AccountInvalidationCause.PERMISSIONS_CHANGED); return null;
        });
        Observation stale = f.observe(); assertEquals(ConsumeResult.NOT_CURRENT,f.rotate(digest(2),digest(3))); assertEquals(stale,f.observe());
    }
    public static void doubleRefresh(AuthTransactionFixture f) {
        f.login(ALICE,digest(1));
        CountDownLatch read = new CountDownLatch(2), start = new CountDownLatch(1);
        ExecutorService executor = Executors.newFixedThreadPool(2);
        List<Future<ConsumeResult>> futures = new ArrayList<>();
        try {
            for (int n : List.of(2,3)) futures.add(executor.submit(() -> {
                // Both initial committed owner reads precede either consumption. UoW must reread.
                RefreshOwner hint = f.store().locateOwner(digest(1),f.budget()).orElseThrow(); read.countDown(); await(start);
                return f.units().committed(f.budget(),tx -> f.store().consumeAndCreate(tx,f.accounts().acquire(tx,hint.identity()),
                        new RotationCommand(digest(1),digest(n),NOW.plusSeconds(1),NOW.plusSeconds(120))));
            }));
            await(read); start.countDown();
            List<ConsumeResult> results = futures.stream().map(AuthUnitOfWorkContract::get).toList();
            Observation after = f.observe();
            assertEquals(1,after.successors().get(digest(1)).size(),"[A10] exactly one durable successor");
            assertEquals(1,after.tokens().values().stream().filter(v->v.state()==RefreshTokenState.ACTIVE).count(),"[A10] one current credential");
            assertEquals(1,results.stream().filter(v->v==ConsumeResult.ROTATED).count(),"[A10] one winner");
            assertEquals(1,results.stream().filter(v->v==ConsumeResult.NOT_CURRENT).count());
        } finally { start.countDown(); stop(executor); }
    }
    public static void closure(AuthTransactionFixture f) {
        SessionId id = f.login(ALICE,digest(1)); SessionId other = f.login(BOB,digest(8));
        f.rotate(digest(1),digest(2)); f.rotate(digest(2),digest(3));
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            assertFalse(f.store().revokeOwnedSession(tx,l,other,SessionCloseReason.LOGOUT,NOW));
            assertFalse(f.store().revokeOwnedSession(tx,l,new SessionId("absent"),SessionCloseReason.LOGOUT,NOW));
            assertTrue(f.store().revokeOwnedSession(tx,l,id,SessionCloseReason.LOGOUT,NOW));
            assertTrue(f.store().revokeOwnedSession(tx,l,id,SessionCloseReason.ADMINISTRATIVE,NOW)); return null;
        });
        Observation closed = f.observe();
        assertEquals(ConsumeResult.NOT_CURRENT,f.rotate(digest(3),digest(4)),"[A13] closed lineage cannot resurrect");
        assertEquals(closed,f.observe(),"[A13] no new successor after closure");
        assertEquals(Optional.of(SessionCloseReason.LOGOUT),closed.sessions().get(id).reason());
        assertFalse(closed.sessions().get(other).closed());
        assertTrue(closed.tokens().get(digest(1)).sessionClosed());
        assertEquals(RefreshTokenState.ROTATED,closed.tokens().get(digest(1)).state());
    }
    public static void concurrentClosure(AuthTransactionFixture f, boolean refreshFirst) {
        SessionId id = f.login(ALICE,digest(1)); Observation before = f.observe();
        CountDownLatch beforeCommit = new CountDownLatch(1), commit = new CountDownLatch(1), secondEntered = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(true);
        f.hook(point -> {
            if (point == Boundary.BEFORE_COMMIT && first.compareAndSet(true,false)) {
                assertEquals(before,f.observe(),"[A13] pending first operation is invisible");
                beforeCommit.countDown(); await(commit);
            }
        });
        ExecutorService executor = Executors.newFixedThreadPool(2);
        java.util.function.Function<Boolean,ConsumeResult> operation = rotate -> f.units().committed(f.budget(),tx -> {
            if (beforeCommit.getCount()==0) secondEntered.countDown();
            var l = f.accounts().acquire(tx,ALICE);
            if (rotate) return f.store().consumeAndCreate(tx,l,new RotationCommand(digest(1),digest(2),NOW.plusSeconds(1),NOW.plusSeconds(120)));
            assertTrue(f.store().revokeOwnedSession(tx,l,id,SessionCloseReason.LOGOUT,NOW.plusSeconds(2))); return null;
        });
        Future<ConsumeResult> one = executor.submit(()->operation.apply(refreshFirst));
        Future<ConsumeResult> two = null;
        try {
            await(beforeCommit); two = executor.submit(()->operation.apply(!refreshFirst)); await(secondEntered);
            assertFalse(two.isDone(),"[A13] second operation cannot escape first account order");
            commit.countDown(); ConsumeResult a = get(one), b = get(two);
            assertEquals(refreshFirst?ConsumeResult.ROTATED:ConsumeResult.NOT_CURRENT,refreshFirst?a:b);
            assertTrue(f.observe().sessions().get(id).closed());
            if (refreshFirst) assertTrue(f.observe().tokens().get(digest(2)).sessionClosed());
            else assertFalse(f.observe().tokens().containsKey(digest(2)));
        } finally { commit.countDown(); stop(executor); f.hook(p->{}); }
    }
    public static void evidence(AuthTransactionFixture f) {
        SessionId id = f.login(ALICE,digest(1)); SessionId expiredId = f.login(ALICE,digest(7));
        f.rotate(digest(1),digest(2));
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            f.store().recordReplayOnce(tx,l,digest(1),NOW.plusSeconds(2));
            f.store().revokeOwnedSession(tx,l,id,SessionCloseReason.LOGOUT,NOW.plusSeconds(2));
            f.materializeExpired(tx,l,digest(7),NOW.plusSeconds(61));
            f.store().revokeOwnedSession(tx,l,expiredId,SessionCloseReason.ADMINISTRATIVE,NOW.plusSeconds(62));
            return null;
        });
        Observation first = f.observe(); RefreshTokenView consumed = first.tokens().get(digest(1));
        assertEquals(RefreshTokenState.ROTATED,consumed.state(),"[A15] rotated tombstone preserved");
        assertEquals(Optional.of(NOW.plusSeconds(1)),consumed.rotatedAt(),"[A15] consume time preserved");
        assertTrue(consumed.replayRecorded(),"[A15] incident preserved"); assertTrue(consumed.closeReason().isEmpty());
        assertEquals(RefreshTokenState.EXPIRED,first.tokens().get(digest(7)).state());
        assertTrue(first.tokens().get(digest(7)).sessionClosed()); assertTrue(first.tokens().get(digest(7)).closeReason().isEmpty());
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            f.materializeExpired(tx,l,digest(1),NOW.plusSeconds(1000));
            f.materializeExpired(tx,l,digest(2),NOW.plusSeconds(1000));
            f.store().revokeOwnedSession(tx,l,id,SessionCloseReason.DISABLE,NOW.plusSeconds(1000));
            assertEquals(consumed,f.store().inspect(tx,l,digest(1)).orElseThrow()); return null;
        });
        assertEquals(first,f.observe(),"[A15] time and repeated close preserve all evidence");
        f.store().locateOwner(digest(1),f.budget()); assertEquals(first,f.observe());
    }
    public static void corruption(AuthTransactionFixture f, Corruption corruption) {
        f.login(ALICE,digest(1)); f.rotate(digest(1),digest(2)); Observation before = f.observe();
        failure(AuthTransitionFailure.INTEGRITY_FAILURE,()-> f.units().committed(f.budget(),tx -> {
            f.corrupt(tx,f.accounts().acquire(tx,ALICE),corruption,digest(1)); return null;
        }));
        assertEquals(before,f.observe(),"[A17] reject corrupt writer without resurrection");
    }
}
