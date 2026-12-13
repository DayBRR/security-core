package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.util.function.LongSupplier;
import static com.davidrr.security.auth.lifecycle.SessionCatalogException.Reason.*;

/** Authorized bounded catalog. Read port must participate in effective account ordering.
 * A Java interface or shared context string alone does not establish physical consistency.
 */
public final class DefaultTransactionalSessionCatalog implements TransactionalSessionCatalog {
    private final SessionCatalogPolicy policy;
    private final SessionLifecycleAuthorityBinding binding;
    private final AuthUnitOfWork units;
    private final AccountIssueStatePort accounts;
    private final SessionCatalogStore store;
    private final CatalogCursorCodec cursors;
    private final Clock clock;
    private final LongSupplier nanos;

    public DefaultTransactionalSessionCatalog(SessionCatalogPolicy policy,
            SessionLifecycleAuthorityBinding binding, AuthUnitOfWork units, AccountIssueStatePort accounts,
            SessionCatalogStore store, SessionCatalogCursorKeys keys, Clock clock, LongSupplier nanos) {
        if (policy==null || binding==null || units==null || accounts==null || store==null || keys==null
                || clock==null || nanos==null) throw LifecycleChecks.invalid();
        this.policy=policy; this.binding=binding; this.units=units; this.accounts=accounts;
        this.store=store; this.cursors=new CatalogCursorCodec(keys,policy.cursorLifetime());
        this.clock=clock; this.nanos=nanos;
    }

    @Override public SessionCatalogPage query(SessionLifecycleAuthority authority, SessionCatalogQuery query,
            SessionCatalogFilter filter) {
        Operation op=new Operation();
        SessionCatalogException problem=null;
        SessionCatalogPage page=null;
        try {
            op.budget=new Budget(policy.lifecycle().operationTimeout(),nanos); time(op);
            if (authority==null || query==null || filter==null) throw failure(DENIED);
            policy.lifecycle().requireQuery(query);
            SecurityIdentity owner=binding.ownerHint(authority,op.budget);
            if (owner==null) throw failure(INVALID_RESULT);
            if (!owner.equals(query.owner())) throw failure(DENIED);
            page=units.committed(op.budget,tx -> {
                if (++op.callbacks!=1) throw failure(INVALID_RESULT);
                try {
                    var lease=accounts.acquire(tx,owner);
                    var facts=authorize(op,tx,lease,authority,query,owner);
                    Instant observedAt=time(op);
                    op.continuation=cursors.read(query,filter,observedAt,op.budget);
                    var rows=store.read(tx,lease,filter,op.continuation.after(),query.pageSize()+1,observedAt);
                    if (rows==null || rows.size()>query.pageSize()+1) throw failure(INVALID_RESULT);
                    // Defensive copy while still under the same protected page read.
                    rows=List.copyOf(rows);
                    var entries=new ArrayList<SessionCatalogEntry>();
                    SessionCatalogPosition last=op.continuation.after().orElse(null);
                    for (var row:rows) {
                        if (row==null || !owner.equals(row.owner())
                                || !query.securityContextId().equals(row.securityContextId())
                                || (last!=null && row.position().compareTo(last)<=0)) throw failure(INVALID_RESULT);
                        SessionCatalogState state=row.stateAt(observedAt);
                        if (!filter.states().contains(state)) throw failure(INVALID_RESULT);
                        last=row.position();
                        if (entries.size()<query.pageSize()) entries.add(new SessionCatalogEntry(row.id(),
                                row.startedAt(),row.absoluteExpiresAt(),row.effectiveExpiresAt(),state,row.closure(),
                                facts.currentSession().filter(row.id()::equals).isPresent()));
                    }
                    Optional<String> next=rows.size()>query.pageSize()
                            ? Optional.of(cursors.write(op.continuation,rows.get(query.pageSize()-1).position(),
                                    query,filter,op.budget)) : Optional.empty();
                    if (!facts.equals(authorize(op,tx,lease,authority,query,owner))) throw failure(DENIED);
                    return op.prepared=new SessionCatalogPage(entries,next,observedAt);
                } catch (AuthTransitionException subordinate) {
                    if (subordinate.failure()==AuthTransitionFailure.COMMIT_UNKNOWN
                            || subordinate.failure()==AuthTransitionFailure.ROLLBACK_CONFIRMED)
                        throw failure(INVALID_RESULT); // only UoW can establish its destination
                    throw subordinate;
                }
            });
            op.ack=true; // no fallible operation between normal UoW return and recording own ACK
            if (op.callbacks!=1 || page==null || page!=op.prepared) throw failure(INVALID_RESULT);
            time(op);
        } catch (RuntimeException error) { problem=classify(op,error); }
        finally {
            if (authority!=null) try { authority.close(); }
            catch (RuntimeException cleanup) {
                if (problem==null) problem=failure(op.ack?FAILED_AFTER_READ:UNAVAILABLE);
            }
        }
        if (problem!=null) throw problem;
        try {
            Instant now=time(op);
            if (!now.isBefore(op.continuation.expiresAt()))
                throw failure(INVALID_CURSOR);
            return page;
        } catch (RuntimeException error) { throw classify(op,error); }
    }

    private SessionAuthorization authorize(Operation op,AuthTransaction tx,AccountIssueLease lease,
            SessionLifecycleAuthority authority,SessionCatalogQuery query,SecurityIdentity owner) {
        if (lease==null) throw failure(INVALID_RESULT);
        accounts.requireActive(tx,lease);
        var facts=binding.requireCurrent(tx,lease,authority);
        if (facts==null || tx.budget()!=op.budget
                || !policy.lifecycle().securityContextId().equals(tx.securityContextId())
                || !owner.equals(facts.owner())) throw failure(INVALID_RESULT);
        facts.requireQuery(query,time(op));
        return facts;
    }
    private Instant time(Operation op) {
        if (Thread.currentThread().isInterrupted()) throw failure(CANCELLED);
        op.budget.requireRemaining();
        Instant now=clock.instant();
        if (now==null || (op.wall!=null && now.isBefore(op.wall))) throw failure(INVALID_TIME);
        op.wall=now; op.budget.requireRemaining(); return now;
    }
    private static SessionCatalogException classify(Operation op,RuntimeException error) {
        if (op.ack) return failure(FAILED_AFTER_READ);
        if (error instanceof SessionCatalogException safe) return safe;
        if (error instanceof SessionLifecycleRejectedException || error instanceof AuthStateRejectedException)
            return failure(DENIED);
        if (error instanceof CancellationException) return failure(CANCELLED);
        if (error instanceof AuthTransitionException transition) return failure(switch(transition.failure()) {
            case COMMIT_UNKNOWN -> COMMIT_UNKNOWN;
            case ROLLBACK_CONFIRMED -> ROLLBACK_CONFIRMED;
            case BUDGET_EXHAUSTED -> TIMEOUT;
            case INVALID_CAPABILITY -> INVALID_CAPABILITY;
            case INTEGRITY_FAILURE -> INVALID_RESULT;
            default -> UNAVAILABLE;
        });
        if (error instanceof DateTimeException || error instanceof ArithmeticException) return failure(INVALID_TIME);
        if (error instanceof IllegalArgumentException || error instanceof NullPointerException) return failure(INVALID_RESULT);
        return failure(UNAVAILABLE);
    }
    private static SessionCatalogException failure(SessionCatalogException.Reason reason) {
        return new SessionCatalogException(reason);
    }
    private static final class Operation {
        Budget budget; Instant wall; boolean ack; int callbacks;
        SessionCatalogPage prepared; CatalogCursorCodec.Continuation continuation;
    }
    private static final class Budget implements AuthOperationBudget {
        final LongSupplier nanos; long last,left; boolean valid=true;
        Budget(Duration timeout,LongSupplier nanos) {this.nanos=nanos; left=timeout.toNanos(); last=sample();}
        private long sample() {
            try { return nanos.getAsLong(); }
            catch(RuntimeException failure) {valid=false; throw failure(UNAVAILABLE);}
        }
        @Override public synchronized Duration remaining() {
            if (!valid) throw failure(INVALID_TIME);
            long now=sample(),delta=now-last; last=now;
            if (delta<0) {valid=false; throw failure(INVALID_TIME);}
            left=delta>=left?0:left-delta;
            if(left==0) throw failure(TIMEOUT);
            return Duration.ofNanos(left);
        }
        @Override public void requireRemaining() {remaining();}
    }
}
