package com.davidrr.security.contract.transaction;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import java.time.Duration;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.*;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static com.davidrr.security.contract.transaction.AuthUnitOfWorkContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** A05/A07. Every protected port is exercised with false, foreign, retired and exhausted handles. */
public final class AccountIssueLeaseContract {
    private AccountIssueLeaseContract() {}
    static List<BiConsumer<AuthTransaction,AccountIssueLease>> operations(AuthTransactionFixture f) {
        return List.of((t,l)-> f.accounts().requireActive(t,l), (t,l)-> f.accounts().requireCurrent(t,l),
                (t,l)-> f.revisions().advance(t,l,AccountInvalidationCause.PERMISSIONS_CHANGED),
                (t,l)-> f.store().inspect(t,l,digest(1)),
                (t,l)-> f.store().create(t,l,new NewRefreshSession(digest(9),NOW,NOW.plusSeconds(60))),
                (t,l)-> f.store().consumeAndCreate(t,l,new RotationCommand(digest(1),digest(2),NOW,NOW.plusSeconds(60))),
                (t,l)-> f.store().recordReplayOnce(t,l,digest(1),NOW),
                (t,l)-> f.store().revokeAll(t,l,SessionCloseReason.ADMINISTRATIVE,NOW),
                (t,l)-> f.store().revokeOwnedSession(t,l,new SessionId("unknown"),SessionCloseReason.LOGOUT,NOW),
                (t,l)-> f.credentials().requireCurrent(t,l,f.authenticate(ALICE)));
    }
    public static void provenance(AuthTransactionFixture f, Supplier<AuthTransactionFixture> factory) {
        Observation before = f.observe();
        f.units().committed(f.budget(),tx -> {
            var lease = f.accounts().acquire(tx,ALICE);
            AuthTransaction fake = new AuthTransaction() {
                public String securityContextId() { return tx.securityContextId(); }
                public AuthOperationBudget budget() { return tx.budget(); }
            };
            failure(AuthTransitionFailure.INVALID_CAPABILITY, () -> f.accounts().acquire(fake,ALICE));
            for (var op : operations(f)) {
                failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> op.accept(fake,lease));
                failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> op.accept(tx,new AccountIssueLease() {}));
            }
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try { get(executor.submit(() -> {
                for (var op : operations(f)) failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> op.accept(tx,lease));
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.accounts().acquire(tx,ALICE)); return null;
            })); } finally { stop(executor); }
            f.invalidateFence(lease);
            for (var op : operations(f)) failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> op.accept(tx,lease));
            return null;
        });
        assertEquals(before,f.observe());
        try (AuthTransactionFixture foreign = factory.get()) {
            AtomicReference<AccountIssueLease> other = new AtomicReference<>();
            foreign.units().committed(foreign.budget(),tx -> { other.set(foreign.accounts().acquire(tx,ALICE)); return null; });
            f.units().committed(f.budget(),tx -> {
                failure(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION,()->foreign.units().committed(foreign.budget(),nested->fail("foreign nested callback")));
                for (var op : operations(f)) failure(AuthTransitionFailure.INVALID_CAPABILITY,() -> op.accept(tx,other.get()));
                return null;
            });
        }
        assertEquals(before,f.observe()); assertEquals(0,f.counts().publications());
    }
    public static void retired(AuthTransactionFixture f, boolean rollback) {
        AtomicReference<AccountIssueLease> old = new AtomicReference<>(); AtomicReference<AuthTransaction> oldTx = new AtomicReference<>();
        Runnable work = () -> f.units().committed(f.budget(),tx -> {
            oldTx.set(tx); old.set(f.accounts().acquire(tx,ALICE));
            if (rollback) throw new AuthStateRejectedException(); return null;
        });
        if (rollback) assertThrows(AuthStateRejectedException.class,work::run); else work.run();
        Observation before = f.observe();
        f.units().committed(f.budget(),tx -> {
            for (var op : operations(f)) {
                AuthTransitionException ex = assertThrows(AuthTransitionException.class,()-> op.accept(tx,old.get()),"[A05] retired lease accepted");
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,ex.failure(),"[A05] wrong retired classification");
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> op.accept(oldTx.get(),old.get()));
            }
            return null;
        });
        assertEquals(before,f.observe(),"[A05] no writes from reused lease");
    }
    public static void activeOtherUnit(AuthTransactionFixture f) {
        AtomicReference<AccountIssueLease> old = new AtomicReference<>(); AtomicReference<AuthTransaction> oldTx = new AtomicReference<>();
        CountDownLatch active = new CountDownLatch(1), release = new CountDownLatch(1);
        // Both callbacks are ACTIVE in their owner threads. B must reject A's capability BEFORE
        // attempting to acquire its own account order, so a lock wait cannot mask the violation.
        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<?> first = executor.submit(() -> f.units().committed(f.budget(),tx -> {
            oldTx.set(tx); old.set(f.accounts().acquire(tx,ALICE)); active.countDown(); await(release); return null;
        }));
        try {
            await(active);
            for (var op : operations(f)) failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> op.accept(oldTx.get(),old.get()));
            f.units().committed(f.budget(),tx -> {
                for (var op : operations(f)) {
                    AuthTransitionException ex = assertThrows(AuthTransitionException.class,()->op.accept(tx,old.get()),"[A05] active lease crossed into B");
                    assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,ex.failure(),"[A05] cross-unit classification");
                }
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.accounts().acquire(oldTx.get(),ALICE));
                release.countDown(); return null;
            });
        } finally { release.countDown(); try { get(first); } finally { stop(executor); } }
        assertEquals(0,f.counts().publications());
    }
    public static void exhausted(AuthTransactionFixture f) {
        Observation before = f.observe(); Budget budget = f.budget();
        failure(AuthTransitionFailure.BUDGET_EXHAUSTED,()-> f.units().committed(budget,tx -> {
            var l = f.accounts().acquire(tx,ALICE); var bob = f.accounts().acquire(tx,BOB);
            CredentialIssueProof p = f.authenticate(ALICE); budget.elapse(Duration.ofSeconds(20));
            AuthTransaction fake = new AuthTransaction() {
                public String securityContextId() { return tx.securityContextId(); }
                public AuthOperationBudget budget() { return budget; }
            };
            for (var op : operations(f)) {
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()->op.accept(fake,l));
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()->op.accept(tx,new AccountIssueLease() {}));
            }
            for (var op : operations(f)) failure(AuthTransitionFailure.BUDGET_EXHAUSTED,()-> op.accept(tx,l));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,bob,p));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,l,new CredentialIssueProof() {}));
            failure(AuthTransitionFailure.BUDGET_EXHAUSTED,()-> f.accounts().acquire(tx,ALICE));
            budget.requireRemaining(); return null;
        }));
        assertEquals(before,f.observe());
    }
    static void disabledAccount(AuthTransactionFixture f) {
        f.login(ALICE,digest(1));
        CredentialIssueProof old = f.authenticate(ALICE);
        f.units().committed(f.budget(),tx -> {
            f.changeAccount(tx,f.accounts().acquire(tx,ALICE),false,false); return null;
        });
        Observation disabled = f.observe();
        assertFalse(disabled.accounts().get(ALICE).admitted());
        assertThrows(AuthStateRejectedException.class,()->f.authenticate(ALICE));
        // A new unit must acquire an already disabled account, not just retain a pre-disable lease.
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            f.accounts().requireActive(tx,l);
            assertThrows(AuthStateRejectedException.class,()->f.accounts().requireCurrent(tx,l));
            assertThrows(AuthStateRejectedException.class,()->f.credentials().requireCurrent(tx,l,old));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,l,new CredentialIssueProof() {}));
            assertThrows(AuthStateRejectedException.class,()->f.store().create(tx,l,
                    new NewRefreshSession(digest(2),NOW,NOW.plusSeconds(60))));
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,l,
                    new RotationCommand(digest(1),digest(3),NOW.plusSeconds(1),NOW.plusSeconds(120))));
            assertEquals(disabled.tokens().get(digest(1)),f.store().inspect(tx,l,digest(1)).orElseThrow());
            return null;
        });
        assertEquals(disabled,f.observe(),"[R04A-05] lease alone neither authenticates nor issues/renews");
        // Synthetic administrative authorization is supplied by this scenario, never by acquire.
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            var next = f.revisions().advance(tx,l,AccountInvalidationCause.PERMISSIONS_CHANGED);
            assertNotEquals(disabled.accounts().get(ALICE).revision(),next);
            f.accounts().requireActive(tx,l);
            assertThrows(AuthStateRejectedException.class,()->f.accounts().requireCurrent(tx,l));
            f.store().revokeAll(tx,l,SessionCloseReason.ADMINISTRATIVE,NOW);
            return null;
        });
        Observation advanced = f.observe();
        assertFalse(advanced.accounts().get(ALICE).admitted());
        assertNotEquals(disabled.accounts().get(ALICE).revision(),advanced.accounts().get(ALICE).revision());
        assertEquals(disabled.advances()+1,advanced.advances());
        assertTrue(advanced.sessions().values().stream().allMatch(Session::closed));
        assertEquals(disabled.accounts().get(BOB),advanced.accounts().get(BOB));
        assertFalse(advanced.tokens().containsKey(digest(2)));
        assertFalse(advanced.tokens().containsKey(digest(3)));
        assertEquals(0,f.counts().publications());
    }
    static void reactivation(AuthTransactionFixture f) {
        f.login(ALICE,digest(1));
        CredentialIssueProof untouchedOld = f.authenticate(ALICE), rejectedOld = f.authenticate(ALICE);
        Observation original = f.observe();
        f.units().committed(f.budget(),tx -> {
            f.changeAccount(tx,f.accounts().acquire(tx,ALICE),false,false); return null;
        });
        Observation disabled = f.observe();
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            assertThrows(AuthStateRejectedException.class,()->f.credentials().requireCurrent(tx,l,rejectedOld));
            return null;
        });
        // Fixture-only administrative transition: the scenario supplies actor authorization.
        // No material change: revision freshness alone must prevent old proof/token resurrection.
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE); f.accounts().requireActive(tx,l);
            f.changeAccount(tx,l,true,false);
            var current = f.accounts().requireCurrent(tx,l);
            assertNotEquals(original.accounts().get(ALICE).revision(),current.revision());
            assertNotEquals(disabled.accounts().get(ALICE).revision(),current.revision());
            return null;
        });
        Observation reactivated = f.observe();
        assertTrue(reactivated.accounts().get(ALICE).admitted());
        assertEquals(original.accounts().get(ALICE).material(),reactivated.accounts().get(ALICE).material());
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE);
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,l,rejectedOld));
            assertThrows(AuthStateRejectedException.class,()->f.credentials().requireCurrent(tx,l,untouchedOld));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,l,new CredentialIssueProof() {}));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,l,f.authenticate(BOB)));
            assertEquals(ConsumeResult.NOT_CURRENT,f.store().consumeAndCreate(tx,l,
                    new RotationCommand(digest(1),digest(2),NOW.plusSeconds(1),NOW.plusSeconds(120))));
            return null;
        });
        assertEquals(reactivated,f.observe(),"[R04A-05] reactivation cannot revive old proof or refresh");
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().identity(untouchedOld));
        SessionId fresh = f.login(ALICE,digest(3));
        assertEquals(reactivated.accounts().get(ALICE).revision(),f.observe().tokens().get(digest(3)).revision());
        assertEquals(fresh,f.observe().tokens().get(digest(3)).owner().sessionId());
        assertEquals(ConsumeResult.ROTATED,f.rotate(digest(3),digest(4)));
        assertEquals(reactivated.accounts().get(ALICE).revision(),f.observe().tokens().get(digest(4)).revision());
        assertFalse(f.observe().tokens().containsKey(digest(2)));
    }
    static void absentAccount(AuthTransactionFixture f) {
        Observation before = f.observe();
        assertThrows(AuthStateRejectedException.class,()->f.units().committed(f.budget(),tx ->
                f.accounts().acquire(tx,new SecurityIdentity("fixture","absent"))));
        assertEquals(before,f.observe(),"[R04A-05] absent account cannot acquire or create state");
    }
    public static void freshRevision(AuthTransactionFixture f) {
        Set<SecurityRevision> historical = new HashSet<>(); historical.add(f.observe().accounts().get(ALICE).revision());
        for (AccountInvalidationCause cause : AccountInvalidationCause.values()) f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE); var next = f.revisions().advance(tx,l,cause);
            assertTrue(historical.add(next)); assertEquals(next,f.accounts().requireCurrent(tx,l).revision());
            assertNotEquals(new SecurityRevision("other-scheme",next.value()),next);
            return null;
        });
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE); f.changeAccount(tx,l,false,true);
            f.accounts().requireActive(tx,l);
            assertThrows(AuthStateRejectedException.class,()-> f.accounts().requireCurrent(tx,l));
            f.store().revokeAll(tx,l,SessionCloseReason.DISABLE,NOW);
            f.changeAccount(tx,l,true,false); assertTrue(historical.add(f.accounts().requireCurrent(tx,l).revision())); return null;
        });
        assertThrows(AuthStateRejectedException.class,()-> f.units().committed(f.budget(),tx -> f.accounts().acquire(tx,new SecurityIdentity("fixture","absent"))));
    }
}
