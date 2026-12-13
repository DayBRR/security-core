package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.function.LongSupplier;
import static com.davidrr.security.auth.lifecycle.SessionLifecycleOutcome.Status;
import static com.davidrr.security.auth.lifecycle.SessionLifecycleOutcome.Reason;

/** Real synchronous logout coordinator. Ports are trusted and must share one physical commit
 * authority; SessionLifecycleOrder enforces the adapter precondition, not production certification.
 * No HTTP/Spring transaction, receipt eviction, compensation, background worker or retry.
 */
public final class DefaultTransactionalSessionLifecycle implements TransactionalSessionLifecycle {
    private final SessionLifecyclePolicy policy;
    private final SessionLifecycleAuthorityBinding binding;
    private final AuthUnitOfWork units;
    private final AccountIssueStatePort accounts;
    private final AtomicRefreshSessionStore sessions;
    private final AccountRevisionWriter revisions;
    private final SessionLifecycleJournal journal;
    private final SessionLifecycleOrder order;
    private final SessionLifecycleObserver observer;
    private final Clock clock;
    private final LongSupplier nanos;

    public DefaultTransactionalSessionLifecycle(SessionLifecyclePolicy policy,
            SessionLifecycleAuthorityBinding binding, AuthUnitOfWork units, AccountIssueStatePort accounts,
            AtomicRefreshSessionStore sessions, AccountRevisionWriter revisions, SessionLifecycleJournal journal,
            SessionLifecycleOrder order, SessionLifecycleObserver observer, Clock clock, LongSupplier nanos) {
        if (policy == null || binding == null || units == null || accounts == null || sessions == null
                || revisions == null || journal == null || order == null || observer == null || clock == null || nanos == null)
            throw new IllegalArgumentException("Invalid session lifecycle composition");
        this.policy=policy; this.binding=binding; this.units=units; this.accounts=accounts;
        this.sessions=sessions; this.revisions=revisions; this.journal=journal; this.order=order;
        this.observer=observer; this.clock=clock; this.nanos=nanos;
    }

    @Override public SessionLifecycleOutcome execute(SessionLifecycleAuthority authority, SessionLifecycleCommand command) {
        Operation op=new Operation();
        SessionLifecycleOutcome result=null;
        try {
            op.budget=new Budget(policy.operationTimeout(),nanos);
            check(op);
            if(authority==null || command==null) throw rejected();
            SecurityIdentity owner=binding.ownerHint(authority,op.budget);
            if(owner==null) throw integrity();
            if(!owner.equals(command.owner()) || !policy.securityContextId().equals(command.securityContextId()))
                throw rejected();
            check(op);
            Object prepared;
            try {
                prepared=units.committed(op.budget,tx -> {
                    if(++op.callbacks!=1) throw integrity();
                    try {
                        AccountIssueLease lease=accounts.acquire(tx,owner);
                        if(lease==null) throw integrity();
                        authorize(op,tx,lease,authority,command,owner);
                        if(!order.establish(tx,lease,command)) {
                            op.unresolved=true;
                            throw new Unresolved();
                        }
                        authorize(op,tx,lease,authority,command,owner);
                        Optional<SessionLifecycleReceipt> previous=journal.find(tx,lease,command);
                        if(previous==null) throw integrity();
                        if(previous.isPresent()) {
                            previous.get().requireMatches(command);
                            if(previous.get().recordedAt().isAfter(check(op))) throw new LocalFailure(Reason.INVALID_TIME);
                        } else {
                            authorize(op,tx,lease,authority,command,owner);
                            Instant now=check(op);
                            Optional<SecurityRevision> revision=Optional.empty();
                            if(command.operation()==SessionLifecycleCommand.Operation.ALL_SESSIONS) {
                                sessions.revokeAll(tx,lease,SessionCloseReason.LOGOUT_ALL,now);
                                revision=Optional.ofNullable(revisions.advance(tx,lease,AccountInvalidationCause.LOGOUT_ALL));
                                if(revision.isEmpty()) throw integrity();
                            } else {
                                // Existence/ownership boolean is deliberately not exposed.
                                sessions.revokeOwnedSession(tx,lease,command.target().orElseThrow(),SessionCloseReason.LOGOUT,now);
                            }
                            SessionLifecycleReceipt receipt=new SessionLifecycleReceipt(command,
                                    SessionLifecycleReceipt.Result.CLOSURE_RECORDED,now,revision);
                            journal.append(tx,lease,receipt);
                            Optional<SessionLifecycleReceipt> persisted=journal.find(tx,lease,command);
                            if(persisted==null || persisted.isEmpty() || !receipt.equals(persisted.get())) throw integrity();
                        }
                        authorize(op,tx,lease,authority,command,owner);
                        return op.prepared=new Object();
                    } catch(AuthTransitionException failure) {
                        // Only the enclosing UoW can establish THIS unit's destination.
                        if(failure.failure()==AuthTransitionFailure.COMMIT_UNKNOWN
                                || failure.failure()==AuthTransitionFailure.ROLLBACK_CONFIRMED) {
                            op.callbackReason=Reason.INTEGRITY_FAILURE;
                            throw integrity();
                        }
                        op.callbackReason=reason(failure); throw failure;
                    } catch(RuntimeException failure) {
                        op.callbackReason=reason(failure); throw failure;
                    }
                });
                op.ack=true; // record ACK before any fallible local check
            } catch(AuthTransitionException failure) {
                op.destination=failure.failure(); throw failure;
            }
            if(op.unresolved) throw new Unresolved();
            if(op.callbacks!=1 || prepared==null || prepared!=op.prepared) throw integrity();
            check(op);
            result=new SessionLifecycleOutcome(Status.CONFIRMED,Reason.NONE);
        } catch(RuntimeException failure) {
            result=failed(op,failure);
        } finally {
            if(authority!=null) {
                try { authority.close(); }
                catch(RuntimeException failure) {
                    if(result!=null && result.status()!=Status.COMMIT_UNKNOWN) {
                        Status status=op.ack ? Status.FAILED_AFTER_COMMIT
                                : result.status()==Status.ROLLBACK_CONFIRMED ? Status.ROLLBACK_CONFIRMED : Status.FAILED_BEFORE_COMMIT;
                        result=new SessionLifecycleOutcome(status,Reason.INTEGRITY_FAILURE);
                    }
                }
            }
            if(result!=null && result.status()==Status.CONFIRMED) {
                try { check(op); }
                catch(RuntimeException failure) {
                    result=new SessionLifecycleOutcome(Status.FAILED_AFTER_COMMIT,technical(reason(failure)));
                }
            }
        }
        // Collected monotonic timing only: observation cannot change certainty or trigger retry.
        if(op.budget!=null && op.budget.valid) {
            try { observer.completed(result.status(),Duration.ofNanos(op.budget.elapsed)); }
            catch(RuntimeException ignored) { /* bounded best effort */ }
        }
        return result;
    }

    private void authorize(Operation op,AuthTransaction tx,AccountIssueLease lease,
            SessionLifecycleAuthority authority,SessionLifecycleCommand command,SecurityIdentity owner) {
        accounts.requireActive(tx,lease);
        SessionAuthorization facts=binding.requireCurrent(tx,lease,authority);
        if(facts==null || tx.budget()!=op.budget || !policy.securityContextId().equals(tx.securityContextId()))
            throw integrity();
        if(!owner.equals(facts.owner())) throw integrity();
        facts.requirePermits(command,check(op));
    }
    private Instant check(Operation op) {
        if(Thread.currentThread().isInterrupted()) throw new LocalFailure(Reason.CANCELLED);
        op.budget.requireRemaining();
        Instant now;
        try { now=clock.instant(); }
        catch(RuntimeException failure) { throw new LocalFailure(Reason.INVALID_TIME); }
        if(now==null || (op.wall!=null && now.isBefore(op.wall))) throw new LocalFailure(Reason.INVALID_TIME);
        op.wall=now; op.budget.requireRemaining(); return now;
    }
    private static SessionLifecycleOutcome failed(Operation op,RuntimeException failure) {
        Reason why=reason(failure);
        if(op.destination==AuthTransitionFailure.COMMIT_UNKNOWN || op.unresolved)
            return new SessionLifecycleOutcome(Status.COMMIT_UNKNOWN,technical(op.callbackReason));
        if(op.ack) return new SessionLifecycleOutcome(Status.FAILED_AFTER_COMMIT,technical(why));
        if(op.destination==AuthTransitionFailure.ROLLBACK_CONFIRMED)
            return new SessionLifecycleOutcome(Status.ROLLBACK_CONFIRMED,op.callbackReason);
        if(failure instanceof SessionLifecycleRejectedException || failure instanceof AuthStateRejectedException)
            return new SessionLifecycleOutcome(Status.DENIED,why);
        return new SessionLifecycleOutcome(Status.FAILED_BEFORE_COMMIT,why);
    }
    private static Reason technical(Reason why) {
        return why==Reason.AUTHORITY_REJECTED || why==Reason.OPERATION_CONFLICT || why==Reason.NONE
                ? Reason.UNEXPECTED : why;
    }
    private static Reason reason(RuntimeException failure) {
        if(failure instanceof LocalFailure local) return local.reason;
        if(failure instanceof Unresolved) return Reason.DEPENDENCY_UNAVAILABLE;
        if(failure instanceof CancellationException) return Reason.CANCELLED;
        if(failure instanceof AuthStateRejectedException) return Reason.AUTHORITY_REJECTED;
        if(failure instanceof SessionLifecycleRejectedException rejection)
            return rejection.reason()==SessionLifecycleRejectedException.Reason.OPERATION_CONFLICT
                    ? Reason.OPERATION_CONFLICT : Reason.AUTHORITY_REJECTED;
        if(failure instanceof AuthTransitionException transition) return switch(transition.failure()) {
            case BUDGET_EXHAUSTED -> Reason.BUDGET_EXHAUSTED;
            case INVALID_CAPABILITY -> Reason.INVALID_CAPABILITY;
            case INCOMPATIBLE_TRANSACTION -> Reason.INCOMPATIBLE_TRANSACTION;
            case DEPENDENCY_UNAVAILABLE -> Reason.DEPENDENCY_UNAVAILABLE;
            case INTEGRITY_FAILURE,COMMIT_UNKNOWN,ROLLBACK_CONFIRMED -> Reason.INTEGRITY_FAILURE;
        };
        return Reason.UNEXPECTED;
    }
    private static SessionLifecycleRejectedException rejected() {
        return new SessionLifecycleRejectedException(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED);
    }
    private static AuthTransitionException integrity() {return new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);}
    private static final class Operation {
        Budget budget; Instant wall; boolean ack,unresolved; int callbacks;
        Object prepared; AuthTransitionFailure destination; Reason callbackReason=Reason.UNEXPECTED;
    }
    private static final class Unresolved extends RuntimeException {
        private static final long serialVersionUID=1L;
        Unresolved(){super("Session operation order unresolved");}
    }
    private static final class LocalFailure extends RuntimeException {
        private static final long serialVersionUID=1L; final Reason reason;
        LocalFailure(Reason reason){super("Session lifecycle local failure");this.reason=reason;}
    }
    private static final class Budget implements AuthOperationBudget {
        final LongSupplier nanos; long last,left,elapsed; boolean valid=true;
        Budget(Duration timeout,LongSupplier nanos){this.nanos=nanos;left=timeout.toNanos();last=sample();}
        private long sample() {
            try{return nanos.getAsLong();}
            catch(RuntimeException failure){valid=false;throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);}
        }
        @Override public synchronized Duration remaining() {
            if(!valid) throw integrity();
            long now=sample(),delta=now-last; // signed modular subtraction supports normal nanoTime wrap
            if(delta<0){valid=false;throw integrity();}
            last=now;
            try{elapsed=Math.addExact(elapsed,delta);}catch(ArithmeticException overflow){valid=false;throw integrity();}
            left=delta>=left ? 0 : left-delta;
            if(left==0) throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);
            return Duration.ofNanos(left);
        }
        @Override public void requireRemaining(){remaining();}
    }
}
