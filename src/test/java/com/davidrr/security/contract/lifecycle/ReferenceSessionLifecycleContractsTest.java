package com.davidrr.security.contract.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.lifecycle.*;
import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import java.time.*;
import java.util.*;
import java.util.function.Function;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.lifecycle.SessionLifecycleFixture.*;

/** Synthetic journal/authority adapter only. No full lifecycle coordinator, filesystem/database
 * durability, revision changes, physical concurrency or production adapter certification.
 */
class ReferenceSessionLifecycleContractsTest {
    @Test void validAndRetired() { try(var f=new Fixture()){SessionLifecycleContract.validAuthority(f);} }
    @Test void cancelled() { try(var f=new Fixture()){SessionLifecycleContract.cancelledAuthority(f);} }
    @Test void foreignOwner() { try(var f=new Fixture()){SessionLifecycleContract.foreignOwner(f);} }
    @Test void repeatAfterSyntheticRestart() { try(var f=new Fixture()){SessionLifecycleContract.exactRepeatSurvivesRestart(f);} }
    @Test void collision() { try(var f=new Fixture()){SessionLifecycleContract.conflictingCommand(f);} }
    @Test void duplicateAppendRollsBack() { try(var f=new Fixture()){SessionLifecycleContract.duplicateAppend(f);} }
    @ParameterizedTest @EnumSource(Destination.class)
    void journalDestinationsOnly(Destination d) {try(var f=new Fixture()){SessionLifecycleContract.destination(f,d);}}
    @Test void closedFakeForeignAndCrossThreadAuthorities() throws Exception {
        try(var f=new Fixture();var other=new Fixture();var a=f.issue(ALICE);var foreign=other.issue(ALICE)) {
            a.close(); a.close();
            for(var bad:List.of(a,foreign,(SessionLifecycleAuthority)()->{}))
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.binding().ownerHint(bad,f.budget())).failure());
            try(var valid=f.issue(ALICE)) {
                var pool=java.util.concurrent.Executors.newSingleThreadExecutor();
                try { assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,pool.submit(() ->
                        assertThrows(AuthTransitionException.class,() -> f.binding().ownerHint(valid,f.budget())).failure()).get()); }
                finally {pool.shutdownNow();}
            }
        }
    }
    @Test void wrongContextAndRetiredLease() {
        try(var f=new Fixture()) {
            var c=new SessionLifecycleCommand(OperationId.random(),"wrong",ALICE,SessionLifecycleCommand.Operation.ALL_SESSIONS,Optional.empty());
            var txs=new AuthTransaction[1];var leases=new AccountIssueLease[1];
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() ->
                f.units().committed(f.budget(),tx->{txs[0]=tx;leases[0]=f.accounts().acquire(tx,ALICE);return f.journal().find(tx,leases[0],c);})).failure());
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,() -> f.journal().find(txs[0],leases[0],command(OperationId.random(),ALICE))).failure());
        }
    }
    @Test void sameIdDifferentTargetScopeAndContextConflict() {
        try(var f=new Fixture()) {
            var c=command(OperationId.random(),ALICE);
            f.units().committed(f.budget(),tx->{f.journal().append(tx,f.accounts().acquire(tx,ALICE),receipt(c));return null;});
            var changed=new SessionLifecycleCommand(c.operationId(),CONTEXT,ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(new SessionId("target")));
            assertEquals(SessionLifecycleRejectedException.Reason.OPERATION_CONFLICT,assertThrows(SessionLifecycleRejectedException.class,
                ()->f.units().committed(f.budget(),tx->f.journal().find(tx,f.accounts().acquire(tx,ALICE),changed))).reason());
            assertThrows(SessionLifecycleRejectedException.class,()->receipt(c).requireMatches(
                new SessionLifecycleCommand(c.operationId(),"other",ALICE,c.operation(),c.target())));
        }
    }
    @Test void bindingAndJournalMutantsFailNamedInvariants() {
        try(var f=new Fixture()) { f.revive=true;
            var e=assertThrows(AssertionError.class,()->SessionLifecycleContract.validAuthority(f));assertTrue(e.getMessage().contains("[AUTH-RETIRED]")); }
        try(var f=new Fixture()) { f.forget=true;
            var e=assertThrows(AssertionError.class,()->SessionLifecycleContract.exactRepeatSurvivesRestart(f));assertTrue(e.getMessage().contains("[JOURNAL-REPEAT]")); }
    }

    @Test void ownedTargetPrimitiveRejectsAnotherAccountsSession() {
        try(var f=new com.davidrr.security.contract.transaction.ReferenceTransactionFixture()) {
            var alice=com.davidrr.security.contract.transaction.AuthTransactionFixture.ALICE;
            var bob=com.davidrr.security.contract.transaction.AuthTransactionFixture.BOB;
            var bobSession=f.login(bob,com.davidrr.security.contract.transaction.AuthTransactionFixture.digest(700));
            var before=f.observe();
            boolean found=f.units().committed(f.budget(),tx -> f.store().revokeOwnedSession(tx,
                    f.accounts().acquire(tx,alice),bobSession,SessionCloseReason.LOGOUT,NOW));
            assertFalse(found);assertEquals(before,f.observe(),"[OWNED-TARGET-NO-IDOR]");
        }
    }
    @ParameterizedTest @EnumSource(Destination.class)
    void authorityRetiresOnEveryUnitDestination(Destination d) {
        try(var f=new Fixture();var a=f.issue(ALICE)) {
            f.destination(d);
            Runnable work=()->f.units().committed(f.budget(),tx -> f.binding().requireCurrent(tx,f.accounts().acquire(tx,ALICE),a));
            if(d==Destination.ACK)work.run(); else assertThrows(AuthTransitionException.class,work::run);
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,
                    ()->f.binding().ownerHint(a,f.budget())).failure());
        }
    }

    static final class Fixture implements SessionLifecycleFixture {
        private Map<OperationId,SessionLifecycleReceipt> durable=new HashMap<>();
        private final Set<Authority> authorities=Collections.newSetFromMap(new IdentityHashMap<>());
        private Tx current;
        private Destination destination=Destination.ACK;
        boolean revive,forget;
        final class Authority implements SessionLifecycleAuthority {
            final SecurityIdentity owner; final Thread thread=Thread.currentThread();
            boolean retired,cancelled; Tx bound;
            Authority(SecurityIdentity owner){this.owner=owner;}
            @Override public void close(){retired=true;}
            @Override public String toString(){return "Authority[REDACTED]";}
        }
        final class Tx implements AuthTransaction {
            final Thread thread=Thread.currentThread(); final AuthOperationBudget budget;
            final Map<OperationId,SessionLifecycleReceipt> staged=new HashMap<>(durable); boolean active=true;
            final Set<Lease> leases=Collections.newSetFromMap(new IdentityHashMap<>());
            Tx(AuthOperationBudget budget){this.budget=budget;}
            public String securityContextId(){return CONTEXT;}
            public AuthOperationBudget budget(){return budget;}
        }
        final class Lease implements AccountIssueLease {
            final Tx tx;final SecurityIdentity owner;
            Lease(Tx tx,SecurityIdentity owner){this.tx=tx;this.owner=owner;}
        }
        private AuthTransitionException invalid(){return new AuthTransitionException(AuthTransitionFailure.INVALID_CAPABILITY);}
        private Tx tx(AuthTransaction value){
            if(!(value instanceof Fixture.Tx t)||t!=current||!t.active||t.thread!=Thread.currentThread())throw invalid();
            t.budget.requireRemaining();return t;
        }
        private Lease lease(AuthTransaction value,AccountIssueLease handle){
            Tx t=tx(value);
            if(!(handle instanceof Fixture.Lease l)||l.tx!=t||!t.leases.contains(l))throw invalid();return l;
        }
        private Authority authority(SessionLifecycleAuthority value){
            if(!(value instanceof Fixture.Authority a)||!authorities.contains(a)||a.thread!=Thread.currentThread()
                    ||(a.retired&&!revive))throw invalid();
            if(a.cancelled)throw new SessionLifecycleRejectedException(SessionLifecycleRejectedException.Reason.AUTHORITY_REJECTED);
            return a;
        }
        public AuthOperationBudget budget(){return new AuthOperationBudget(){
            public Duration remaining(){return Duration.ofSeconds(1);} public void requireRemaining(){}
        };}
        public AuthUnitOfWork units(){return new AuthUnitOfWork(){
            public <T>T committed(AuthOperationBudget b,Function<AuthTransaction,T> callback){
                if(current!=null)throw new AuthTransitionException(AuthTransitionFailure.INCOMPATIBLE_TRANSACTION);
                Tx t=new Tx(b);current=t;
                try{
                    T value=callback.apply(t);
                    if(destination==Destination.ROLLBACK)throw new AuthTransitionException(AuthTransitionFailure.ROLLBACK_CONFIRMED);
                    if(destination!=Destination.UNKNOWN_NOT_DURABLE)durable=new HashMap<>(t.staged);
                    if(destination==Destination.UNKNOWN_DURABLE||destination==Destination.UNKNOWN_NOT_DURABLE)
                        throw new AuthTransitionException(AuthTransitionFailure.COMMIT_UNKNOWN);
                    return value;
                }finally{
                    t.active=false;current=null;
                    for(Authority a:authorities)if(a.bound==t)a.close();
                }
            }
        };}
        public AccountIssueStatePort accounts(){return new AccountIssueStatePort(){
            public AccountIssueLease acquire(AuthTransaction value,SecurityIdentity owner){
                Tx t=tx(value);var l=new Lease(t,owner);t.leases.add(l);return l;
            }
            public void requireActive(AuthTransaction value,AccountIssueLease l){lease(value,l);}
            public AccountSecuritySnapshot requireCurrent(AuthTransaction value,AccountIssueLease l){throw new UnsupportedOperationException("Not an issuance fixture");}
        };}
        public SessionLifecycleAuthorityBinding binding(){return new SessionLifecycleAuthorityBinding(){
            public SecurityIdentity ownerHint(SessionLifecycleAuthority value,AuthOperationBudget b){
                Authority a=authority(value);b.requireRemaining();return a.owner;
            }
            public SessionAuthorization requireCurrent(AuthTransaction value,AccountIssueLease handle,SessionLifecycleAuthority candidate){
                Authority a=authority(candidate);Lease l=lease(value,handle);
                if(!a.owner.equals(l.owner)||(a.bound!=null&&a.bound!=l.tx))throw invalid();
                a.bound=l.tx;
                return new SessionAuthorization(CONTEXT,a.owner,a.owner,EnumSet.allOf(SessionAuthorization.Capability.class),
                        Optional.of(new SessionId("current")),NOW.minusSeconds(1),NOW.plusSeconds(60));
            }
        };}
        public SessionLifecycleJournal journal(){return new SessionLifecycleJournal(){
            private Lease check(AuthTransaction tx,AccountIssueLease handle,SessionLifecycleCommand c){
                Lease l=lease(tx,handle);if(!CONTEXT.equals(c.securityContextId())||!l.owner.equals(c.owner()))throw invalid();return l;
            }
            public Optional<SessionLifecycleReceipt> find(AuthTransaction tx,AccountIssueLease handle,SessionLifecycleCommand c){
                Lease l=check(tx,handle,c);var r=l.tx.staged.get(c.operationId());if(r!=null)r.requireMatches(c);return Optional.ofNullable(r);
            }
            public void append(AuthTransaction tx,AccountIssueLease handle,SessionLifecycleReceipt r){
                Lease l=check(tx,handle,r.command());
                if(l.tx.staged.putIfAbsent(r.command().operationId(),r)!=null)
                    throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
            }
        };}
        public SessionLifecycleAuthority issue(SecurityIdentity owner){var a=new Authority(owner);authorities.add(a);return a;}
        public void cancel(SessionLifecycleAuthority value){authority(value).cancelled=true;}
        public void destination(Destination d){destination=d;}
        public Map<OperationId,SessionLifecycleReceipt> observe(){return Map.copyOf(durable);}
        public void restart(){authorities.forEach(Authority::close);authorities.clear();if(forget)durable.clear();}
        public void close(){authorities.forEach(Authority::close);}
    }
}
