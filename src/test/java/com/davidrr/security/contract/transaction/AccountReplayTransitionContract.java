package com.davidrr.security.contract.transaction;

import com.davidrr.security.auth.transaction.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.*;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static com.davidrr.security.contract.transaction.AuthUnitOfWorkContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** A11/A12/A14, U02/U03/U04. ACCOUNT is explicit in fixture composition, never a Core default.
 * Eligibility is synthetic input. These scenarios make no decisions on replay windows/precedence.
 */
public final class AccountReplayTransitionContract {
    private AccountReplayTransitionContract() {}
    public static void atomicAccount(AuthTransactionFixture f) {
        f.login(ALICE,digest(1)); f.login(ALICE,digest(7)); f.login(BOB,digest(8)); f.rotate(digest(1),digest(2));
        Observation before = f.observe(); AtomicInteger observations = new AtomicInteger();
        f.hook(point -> {
            if (point == Boundary.BEFORE_COMMIT) { assertEquals(before,f.observe(),"[A11] no partial ACCOUNT commit"); observations.incrementAndGet(); }
            if (point == Boundary.AFTER_DURABLE_BEFORE_ACK) {
                Observation after = f.observe(); assertTrue(after.tokens().get(digest(1)).replayRecorded());
                assertEquals(before.advances()+1,after.advances()); assertEquals(before.evidence()+1,after.evidence());
                assertTrue(after.sessions().values().stream().filter(s->s.owner().equals(ALICE)).allMatch(Session::closed));
                observations.incrementAndGet();
            }
        });
        assertTrue(f.replay(digest(1))); f.hook(p -> {}); assertEquals(2,observations.get());
        assertFalse(f.observe().tokens().get(digest(8)).sessionClosed());
        assertNotEquals(before.accounts().get(ALICE).revision(),f.observe().accounts().get(ALICE).revision());
        assertEquals(before.accounts().get(BOB),f.observe().accounts().get(BOB));
    }
    public static void deduplicated(AuthTransactionFixture f) {
        f.login(ALICE,digest(1)); f.rotate(digest(1),digest(2)); assertTrue(f.replay(digest(1)));
        SessionId fresh = f.login(ALICE,digest(3)); Observation before = f.observe();
        boolean repeated = f.replay(digest(1)); Observation after = f.observe();
        assertEquals(before,after,"[A11] repeated incident cannot close new login or advance revision");
        assertFalse(after.sessions().get(fresh).closed(),"[A11] new login survives repeated evidence");
        assertFalse(repeated,"[A11] marker inserted once");
    }
    public static void sameUnit(AuthTransactionFixture f) {
        f.login(ALICE,digest(1)); f.rotate(digest(1),digest(2));
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            assertTrue(f.store().recordReplayOnce(tx,l,digest(1),NOW));
            RefreshTokenView transientView = f.store().inspect(tx,l,digest(1)).orElseThrow();
            assertTrue(transientView.replayRecorded()); assertFalse(transientView.sessionClosed());
            assertFalse(f.store().recordReplayOnce(tx,l,digest(1),NOW),"[A11] duplicate in same unit");
            f.store().revokeAll(tx,l,SessionCloseReason.REPLAY,NOW);
            f.revisions().advance(tx,l,AccountInvalidationCause.REPLAY_CONFIRMED); f.mandatoryEvidence(tx); return false;
        });
        assertTrue(f.observe().tokens().get(digest(1)).sessionClosed()); assertEquals(1,f.observe().advances());
        // REPLAY reason on the active successor does not claim it was itself replayed.
        assertEquals(Optional.of(SessionCloseReason.REPLAY),f.observe().tokens().get(digest(2)).closeReason());
        assertFalse(f.observe().tokens().get(digest(2)).replayRecorded());
    }
    public static void distinctEvidence(AuthTransactionFixture f) {
        f.login(ALICE,digest(1)); f.rotate(digest(1),digest(2)); f.rotate(digest(2),digest(3));
        assertTrue(f.replay(digest(1))); SessionId fresh = f.login(ALICE,digest(4));
        assertFalse(f.replay(digest(1))); assertFalse(f.observe().sessions().get(fresh).closed());
        int advances = f.observe().advances(); assertTrue(f.replay(digest(2)));
        assertTrue(f.observe().sessions().get(fresh).closed()); assertEquals(advances+1,f.observe().advances());
        assertTrue(f.observe().tokens().get(digest(1)).replayRecorded()); assertTrue(f.observe().tokens().get(digest(2)).replayRecorded());
    }
    public static void rollback(AuthTransactionFixture f, Boundary point) {
        f.login(ALICE,digest(1)); f.login(ALICE,digest(7)); f.rotate(digest(1),digest(2));
        Observation before = f.observe(); Counts counts = f.counts(); f.failAt(point);
        failure(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE,()-> f.replay(digest(1)));
        assertEquals(before,f.observe(),"[A12] marker closure revision evidence share rollback");
        assertEquals(counts.publications(),f.counts().publications()); assertEquals(counts.returned(),f.counts().returned());
        f.failAt(null); assertTrue(f.replay(digest(1))); assertEquals(before.advances()+1,f.observe().advances());
    }
    public static void unknown(AuthTransactionFixture f, CommitMode mode) {
        f.login(ALICE,digest(1)); f.rotate(digest(1),digest(2)); Observation before = f.observe(); Counts counts = f.counts();
        f.commitMode(mode);
        failure(mode == CommitMode.ROLLBACK ? AuthTransitionFailure.ROLLBACK_CONFIRMED : AuthTransitionFailure.COMMIT_UNKNOWN,()-> f.replay(digest(1)));
        Observation after = f.observe();
        if (mode == CommitMode.UNKNOWN_DURABLE) {
            assertTrue(after.tokens().get(digest(1)).replayRecorded()); assertTrue(after.tokens().get(digest(2)).sessionClosed());
            assertEquals(before.advances()+1,after.advances()); assertEquals(before.evidence()+1,after.evidence());
        } else assertEquals(before,after);
        assertEquals(counts.callbacks()+1,f.counts().callbacks()); assertEquals(counts.publications(),f.counts().publications());
        assertEquals(counts.returned(),f.counts().returned()); f.commitMode(CommitMode.CONFIRMED);
    }
    public static void invalidationOrders(AuthTransactionFixture f, AccountInvalidationCause cause, boolean refreshFirst) {
        f.login(ALICE,digest(1)); CredentialIssueProof old = f.authenticate(ALICE);
        if (refreshFirst) assertEquals(ConsumeResult.ROTATED,f.rotate(digest(1),digest(2)));
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            f.store().revokeAll(tx,l,SessionCloseReason.LOGOUT_ALL,NOW);
            if (cause == AccountInvalidationCause.ACCOUNT_DISABLED) f.changeAccount(tx,l,false,false);
            else if (cause == AccountInvalidationCause.CREDENTIALS_CHANGED) f.changeAccount(tx,l,true,true);
            else f.revisions().advance(tx,l,cause);
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,l,
                    new RotationCommand(digest(1),digest(9),NOW.plusSeconds(1),NOW.plusSeconds(120))));
            return null;
        });
        Observation invalidated = f.observe();
        assertTrue(invalidated.sessions().values().stream().allMatch(Session::closed));
        assertThrows(AuthStateRejectedException.class,()-> f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE); f.credentials().requireCurrent(tx,l,old);
            return f.store().create(tx,l,new NewRefreshSession(digest(3),NOW,NOW.plusSeconds(60)));
        }));
        assertEquals(invalidated,f.observe(),"[A14] stale login cannot escape invalidation");
        if (cause != AccountInvalidationCause.ACCOUNT_DISABLED) assertNotNull(f.login(ALICE,digest(4)));
        if (refreshFirst) assertTrue(invalidated.tokens().get(digest(2)).sessionClosed());
        else assertFalse(invalidated.tokens().containsKey(digest(2)));
    }
    public static void concurrentInvalidation(AuthTransactionFixture f, AccountInvalidationCause cause, boolean refreshFirst) {
        f.login(ALICE,digest(1)); CredentialIssueProof old = f.authenticate(ALICE); Observation before = f.observe();
        CountDownLatch pending = new CountDownLatch(1), commit = new CountDownLatch(1), entered = new CountDownLatch(1);
        AtomicBoolean first = new AtomicBoolean(true);
        f.hook(point -> { if (point == Boundary.BEFORE_COMMIT && first.compareAndSet(true,false)) {
            assertEquals(before,f.observe(),"[A14] first unit still uncommitted"); pending.countDown(); await(commit);
        }});
        java.util.function.Function<Boolean,ConsumeResult> operation = refresh -> {
            return f.units().committed(f.budget(),tx -> {
                if (pending.getCount()==0) entered.countDown();
                var l = f.accounts().acquire(tx,ALICE);
                if (refresh) return f.store().consumeAndCreate(tx,l,new RotationCommand(digest(1),digest(2),NOW.plusSeconds(1),NOW.plusSeconds(120)));
                f.store().revokeAll(tx,l,SessionCloseReason.LOGOUT_ALL,NOW);
                if (cause == AccountInvalidationCause.ACCOUNT_DISABLED) f.changeAccount(tx,l,false,false);
                else if (cause == AccountInvalidationCause.CREDENTIALS_CHANGED) f.changeAccount(tx,l,true,true);
                else f.revisions().advance(tx,l,cause);
                return null;
            });
        };
        ExecutorService executor = Executors.newFixedThreadPool(2);
        Future<ConsumeResult> one = executor.submit(()->operation.apply(refreshFirst));
        try {
            await(pending); Future<ConsumeResult> two = executor.submit(()->operation.apply(!refreshFirst)); await(entered);
            assertFalse(two.isDone(),"[A14] second writer must respect pending account order"); commit.countDown();
            ConsumeResult a = get(one), b = get(two);
            assertEquals(refreshFirst?ConsumeResult.ROTATED:ConsumeResult.NOT_CURRENT,refreshFirst?a:b);
            assertTrue(f.observe().sessions().values().stream().allMatch(Session::closed));
            if (refreshFirst) assertTrue(f.observe().tokens().get(digest(2)).sessionClosed());
            else assertFalse(f.observe().tokens().containsKey(digest(2)));
            Observation invalidated = f.observe();
            assertThrows(AuthStateRejectedException.class,()->f.units().committed(f.budget(),tx -> {
                f.credentials().requireCurrent(tx,f.accounts().acquire(tx,ALICE),old); return null;
            }));
            assertEquals(invalidated,f.observe());
        } finally { commit.countDown(); stop(executor); f.hook(p->{}); }
    }
}
