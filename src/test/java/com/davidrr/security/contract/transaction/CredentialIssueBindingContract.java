package com.davidrr.security.contract.transaction;

import com.davidrr.security.auth.transaction.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;
import static com.davidrr.security.contract.transaction.AuthTransactionFixture.*;
import static com.davidrr.security.contract.transaction.AuthUnitOfWorkContract.*;
import static org.junit.jupiter.api.Assertions.*;

/** A05/A06: material and revision are captured together by a synthetic credential provider. */
public final class CredentialIssueBindingContract {
    private CredentialIssueBindingContract() {}
    public static void lifecycle(AuthTransactionFixture f, CommitMode mode, boolean callbackFailure) {
        CredentialIssueProof proof = f.authenticate(ALICE); assertEquals(ALICE,f.credentials().identity(proof));
        f.commitMode(mode);
        AtomicReference<AuthTransaction> oldTx = new AtomicReference<>(); AtomicReference<AccountIssueLease> oldLease = new AtomicReference<>();
        Runnable attempt = () -> f.units().committed(f.budget(),tx -> {
            var lease = f.accounts().acquire(tx,ALICE); oldTx.set(tx); oldLease.set(lease);
            f.credentials().requireCurrent(tx,lease,proof); f.credentials().requireCurrent(tx,lease,proof);
            assertEquals(ALICE,f.credentials().identity(proof));
            if (callbackFailure) throw new AuthStateRejectedException();
            return null;
        });
        if (callbackFailure) assertThrows(AuthStateRejectedException.class,attempt::run);
        else if (mode == CommitMode.CONFIRMED) attempt.run();
        else failure(mode == CommitMode.ROLLBACK ? AuthTransitionFailure.ROLLBACK_CONFIRMED : AuthTransitionFailure.COMMIT_UNKNOWN,attempt::run);
        f.commitMode(CommitMode.CONFIRMED);
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(proof));
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(oldTx.get(),oldLease.get(),proof));
        Observation before = f.observe();
        f.units().committed(f.budget(),tx -> {
            var lease = f.accounts().acquire(tx,ALICE);
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(tx,lease,proof)); return null;
        });
        assertEquals(before,f.observe()); assertEquals(0,f.counts().publications());
    }
    public static void provenance(AuthTransactionFixture f, Supplier<AuthTransactionFixture> factory) {
        CredentialIssueProof fake = new CredentialIssueProof() {};
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(fake));
        CredentialIssueProof valid = f.authenticate(ALICE);
        f.units().committed(f.budget(),tx -> {
            var alice = f.accounts().acquire(tx,ALICE); var bob = f.accounts().acquire(tx,BOB);
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(tx,alice,fake));
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(tx,bob,valid));
            f.credentials().requireCurrent(tx,alice,valid);
            ExecutorService executor = Executors.newSingleThreadExecutor();
            try { get(executor.submit(() -> {
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(valid));
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(tx,alice,valid)); return null;
            })); } finally { stop(executor); }
            return null;
        });
        try (AuthTransactionFixture foreign = factory.get()) {
            CredentialIssueProof other = foreign.authenticate(ALICE);
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(other));
            f.units().committed(f.budget(),tx -> {
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().requireCurrent(tx,f.accounts().acquire(tx,ALICE),other)); return null;
            });
        }
        CredentialIssueProof expired = f.authenticate(ALICE); f.expire(expired);
        assertThrows(AuthStateRejectedException.class,()-> f.credentials().identity(expired));
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(expired));
        CredentialIssueProof bindingExpired = f.authenticate(ALICE); f.expire(bindingExpired);
        assertThrows(AuthStateRejectedException.class,()->f.units().committed(f.budget(),tx -> {
            f.credentials().requireCurrent(tx,f.accounts().acquire(tx,ALICE),bindingExpired); return null;
        }));
        failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().identity(bindingExpired));
        assertTrue(f.observe().tokens().isEmpty()); assertEquals(0,f.counts().publications());
    }
    public static void boundInOtherActiveUnit(AuthTransactionFixture f) {
        AtomicReference<CredentialIssueProof> bound = new AtomicReference<>();
        CountDownLatch active = new CountDownLatch(1), release = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        Future<?> first = executor.submit(()-> {
            CredentialIssueProof p = f.authenticate(ALICE); bound.set(p);
            return f.units().committed(f.budget(),tx -> {
                f.credentials().requireCurrent(tx,f.accounts().acquire(tx,ALICE),p);
                active.countDown(); await(release); return null;
            });
        });
        try {
            await(active);
            f.units().committed(f.budget(),tx -> {
                // Genuine proof belongs to A's active attempt/thread. B cannot rebind or read it.
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().identity(bound.get()));
                failure(AuthTransitionFailure.INVALID_CAPABILITY,()->f.credentials().requireCurrent(tx,new AccountIssueLease(){},bound.get()));
                release.countDown(); return null;
            });
        } finally { release.countDown(); try { get(first); } finally { stop(executor); } }
        assertEquals(0,f.counts().publications()); assertTrue(f.observe().tokens().isEmpty());
    }
    public static void representations(AuthTransactionFixture f) {
        CredentialIssueProof proof = f.authenticate(ALICE);
        f.units().committed(f.budget(),tx -> {
            var l = f.accounts().acquire(tx,ALICE); f.credentials().requireCurrent(tx,l,proof);
            for (Object handle : new Object[]{tx,l,proof}) {
                assertTrue(handle.toString().endsWith("[REDACTED]"));
                assertFalse(handle.toString().contains(ALICE.subjectId()));
                assertFalse(handle.toString().contains(f.accounts().requireCurrent(tx,l).revision().value()));
            }
            return null;
        });
        assertEquals("Authentication transition failed",failure(AuthTransitionFailure.INVALID_CAPABILITY,
                ()->f.credentials().identity(proof)).getMessage());
    }
    public static void obsolete(AuthTransactionFixture f, AccountInvalidationCause cause) {
        CredentialIssueProof old = f.authenticate(ALICE);
        CountDownLatch invalidated = new CountDownLatch(1);
        ExecutorService executor = Executors.newSingleThreadExecutor();
        try {
            get(executor.submit(() -> f.units().committed(f.budget(),tx -> {
                var l = f.accounts().acquire(tx,ALICE);
                if (cause == AccountInvalidationCause.CREDENTIALS_CHANGED) f.changeAccount(tx,l,true,true);
                else { f.store().revokeAll(tx,l,SessionCloseReason.LOGOUT_ALL,NOW); f.revisions().advance(tx,l,cause); }
                return null;
            })));
            invalidated.countDown(); await(invalidated); Observation afterChange = f.observe();
            assertThrows(AuthStateRejectedException.class,()-> f.units().committed(f.budget(),tx -> {
                var l = f.accounts().acquire(tx,ALICE); f.credentials().requireCurrent(tx,l,old);
                f.store().create(tx,l,new NewRefreshSession(digest(1),NOW,NOW.plusSeconds(60))); return null;
            }));
            assertEquals(afterChange,f.observe(),"[A06] obsolete proof did not create a session");
            failure(AuthTransitionFailure.INVALID_CAPABILITY,()-> f.credentials().identity(old));
            assertNotNull(f.login(ALICE,digest(2))); // new authentication, not revision relabeling
        } finally { stop(executor); }
    }
}
