package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.lifecycle.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorContract.*;
import static org.junit.jupiter.api.Assertions.*;

class TransactionalSessionLogoutTest {
    @Test void individualFullLineageAndIndependentSessions(){try(var f=new ReferenceLogoutCoordinatorFixture()){local(f);}}
    @Test void globalAndAccountIsolation(){try(var f=new ReferenceLogoutCoordinatorFixture()){global(f);}}
    @Test void foreignTargetIsUniform(){try(var f=new ReferenceLogoutCoordinatorFixture()){foreignTarget(f);}}
    @Test void exactGlobalRepeat(){try(var f=new ReferenceLogoutCoordinatorFixture()){repeat(f);}}
    @Test void journalRollback(){try(var f=new ReferenceLogoutCoordinatorFixture()){rollbackReceipt(f);}}
    @Test void markersSurviveLogout(){try(var f=new ReferenceLogoutCoordinatorFixture()){marker(f);}}
    @Test void absentForeignAndAlreadyClosedAreUniform() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] a=login(f,ALICE),b=login(f,BOB);
            try {
                for(var id:List.of(new SessionId("absent"),f.session(b),f.session(a),f.session(a))) {
                    var r=f.logout(f.issue(ALICE,Optional.empty()),f.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(id)));
                    assertEquals(SessionLifecycleOutcome.Status.CONFIRMED,r.status());assertEquals(SessionLifecycleOutcome.Reason.NONE,r.reason());
                    assertEquals("SessionLifecycleOutcome[REDACTED]",r.toString());
                }
            }finally{Arrays.fill(a,'\0');Arrays.fill(b,'\0');}
        }
    }
    @Test void repeatedLocalPreservesFirstReasonAndTimestamp() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] a=login(f,ALICE);
            try{
                var id=f.session(a);var c=f.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(id));
                confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));var first=f.observe().closures().get(id);
                f.elapse(Duration.ofSeconds(1));confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));
                confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.command(ALICE,c.operation(),c.target())));
                assertEquals(first,f.observe().closures().get(id));
            }finally{Arrays.fill(a,'\0');}
        }
    }
    @Test void newGlobalOperationIsAnotherBarrier() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var first=f.all();confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),first));
            char[] a=login(f,ALICE);
            try{
                var before=f.observe();confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),first));assertEquals(before,f.observe());
                confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
                assertTrue(f.observe().tokens().get(f.digest(a)).sessionClosed());
                assertNotEquals(before.accounts().get(ALICE).revision(),f.observe().accounts().get(ALICE).revision());
            }finally{Arrays.fill(a,'\0');}
        }
    }
    @Test void globalAdvancesWithoutRefreshAndOnDisabledAccount() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.disable(ALICE);var before=f.observe().accounts().get(ALICE);
            confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
            assertNotEquals(before.revision(),f.observe().accounts().get(ALICE).revision());
            assertFalse(f.observe().accounts().get(ALICE).admitted());
        }
    }
    @ParameterizedTest @EnumSource(Mode.class)
    void destinationsAndRetirement(Mode mode) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] a=login(f,ALICE);Arrays.fill(a,'\0');
            var before=f.observe();var count=f.counts();var authority=f.issue(ALICE,Optional.empty());f.mode=mode;
            var out=f.logout(authority,f.all());
            var expected=switch(mode){case ACK->SessionLifecycleOutcome.Status.CONFIRMED;case ROLLBACK->SessionLifecycleOutcome.Status.ROLLBACK_CONFIRMED;default->SessionLifecycleOutcome.Status.COMMIT_UNKNOWN;};
            assertEquals(expected,out.status());assertTrue(authority.retired,"[RETIRE]");
            assertEquals(count.callbacks()+1,f.counts().callbacks());assertEquals(count.units()+1,f.counts().units());
            assertEquals(count.closes()+1,f.counts().closes());
            if(mode==Mode.ACK||mode==Mode.UNKNOWN_DURABLE){assertEquals(1,f.observe().receipts().size());assertEquals(count.commits()+1,f.counts().commits());}
            else {assertEquals(before,f.observe());assertEquals(count.commits(),f.counts().commits());}
        }
    }
    @ParameterizedTest @EnumSource(value=Point.class,names={"BEFORE_CLOSE","AFTER_CLOSE","BEFORE_REVISION","AFTER_REVISION","BEFORE_APPEND","AFTER_APPEND","BEFORE_COMMIT"})
    void writeFailuresAreAtomic(Point point) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] a=login(f,ALICE);Arrays.fill(a,'\0');var before=f.observe();f.failure=point;
            var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
            assertEquals(SessionLifecycleOutcome.Status.FAILED_BEFORE_COMMIT,out.status());
            assertEquals(before,f.observe());assertEquals(SessionLifecycleOutcome.Reason.DEPENDENCY_UNAVAILABLE,out.reason());
        }
    }
    @ParameterizedTest @EnumSource(value=Mode.class,names={"UNKNOWN_DURABLE","UNKNOWN_NOT_DURABLE"})
    void unknownExplicitResolutionHasFreshAuthorityAndNoRetry(Mode mode) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var c=f.all();f.mode=mode;var old=f.issue(ALICE,Optional.empty());var before=f.counts();
            assertEquals(SessionLifecycleOutcome.Status.COMMIT_UNKNOWN,f.logout(old,c).status());
            assertEquals(before.units()+1,f.counts().units(),"[NO-RETRY]");
            assertTrue(old.retired);f.mode=Mode.ACK;
            assertEquals(SessionLifecycleOutcome.Status.FAILED_BEFORE_COMMIT,f.logout(old,c).status());
            var durable=f.observe();f.ordered=false;var counts=f.counts();
            assertEquals(SessionLifecycleOutcome.Status.COMMIT_UNKNOWN,f.logout(f.issue(ALICE,Optional.empty()),c).status());
            assertEquals(durable,f.observe());assertEquals(counts.commits(),f.counts().commits());
            f.ordered=true;confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));
            assertEquals(1,f.observe().receipts().size());
            if(mode==Mode.UNKNOWN_DURABLE)assertEquals(durable,f.observe());
        }
    }
    @Test void noOrderMeansNoJournalOrBusinessWrites() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.ordered=false;var before=f.observe();
            f.hook=p->{assertNotEquals(Point.FIND,p);assertNotEquals(Point.BEFORE_CLOSE,p);assertNotEquals(Point.BEFORE_APPEND,p);};
            assertEquals(SessionLifecycleOutcome.Status.COMMIT_UNKNOWN,f.logout(f.issue(ALICE,Optional.empty()),f.all()).status());
            assertEquals(before,f.observe());
        }
    }
    @ParameterizedTest @EnumSource(value=AuthTransitionFailure.class,names={"COMMIT_UNKNOWN","ROLLBACK_CONFIRMED"})
    void subordinateCannotClaimDestination(AuthTransitionFailure forged) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.order=(tx,l,c)->{throw new AuthTransitionException(forged);};f.coordinator=f.newCoordinator();var before=f.observe();
            var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
            assertEquals(SessionLifecycleOutcome.Status.FAILED_BEFORE_COMMIT,out.status());
            assertEquals(SessionLifecycleOutcome.Reason.INTEGRITY_FAILURE,out.reason());assertEquals(before,f.observe());
        }
    }
    @Test void ownUowUnknownOverridesCallbackDenial() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            AuthUnitOfWork unknown=new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> callback) {
                try{return f.units.committed(b,callback);}catch(RuntimeException failure){throw new AuthTransitionException(AuthTransitionFailure.COMMIT_UNKNOWN);}
            }};
            f.coordinator=new DefaultTransactionalSessionLifecycle(f.policy,f.authorityBinding,unknown,f.accounts,f.store,f.revisions,f.journal,f.order,f.observer,f.clock,f.nanos);
            var a=f.issue(ALICE,Set.of(),Optional.empty());
            var out=f.logout(a,f.all());assertEquals(SessionLifecycleOutcome.Status.COMMIT_UNKNOWN,out.status());assertTrue(a.retired);
        }
    }
    @Test void postAckFailureRetainsCertainty() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.failure=Point.ACK;
            var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
            assertEquals(SessionLifecycleOutcome.Status.FAILED_AFTER_COMMIT,out.status());
            assertEquals(1,f.observe().receipts().size());assertTrue(f.acknowledged());
        }
    }
    @Test void observerFailureCannotChangeDestination() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.observerFails=true;confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
            assertEquals(1,f.counts().observations());assertEquals(1,f.counts().commits());assertEquals(1,f.counts().units());
        }
    }
    @Test void closeFailureCannotProduceSuccessButRetainsAck() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            f.closeFails=true;var a=f.issue(ALICE,Optional.empty());var r=f.logout(a,f.all());
            assertTrue(a.retired);assertEquals(SessionLifecycleOutcome.Status.FAILED_AFTER_COMMIT,r.status());
            assertEquals(1,f.observe().receipts().size());assertEquals(1,f.counts().closes());
        }
    }
    @ParameterizedTest @ValueSource(strings={"fake","foreign-issuer","owner","context","retired","cancelled","expired","future","transaction","capability","current-link","foreign-link","delegated"})
    void adversarialAuthorityHasNoEffects(String bad) {
        try(var f=new ReferenceLogoutCoordinatorFixture();var other=new ReferenceLogoutCoordinatorFixture()) {
            char[] a=login(f,ALICE),b=login(f,BOB);
            try{
                var authority=f.issue(ALICE,Optional.empty());SessionLifecycleAuthority input=authority;var c=f.all();
                switch(bad) {
                    case "fake" -> input=()->{};
                    case "foreign-issuer" -> input=other.issue(ALICE,Optional.empty());
                    case "owner" -> input=f.issue(BOB,Optional.empty());
                    case "context" -> authority.context="other";
                    case "retired" -> authority.close();
                    case "cancelled" -> authority.cancelled=true;
                    case "expired" -> authority.until=START;
                    case "future" -> authority.from=START.plusSeconds(1);
                    case "transaction" -> f.prebind(authority);
                    case "capability" -> authority.capabilities=Set.of(SessionAuthorization.Capability.LOGOUT_CURRENT);
                    case "current-link" -> c=f.command(ALICE,SessionLifecycleCommand.Operation.CURRENT_SESSION,Optional.of(f.session(a)));
                    case "foreign-link" -> {authority.session=Optional.of(f.session(b));c=f.command(ALICE,SessionLifecycleCommand.Operation.CURRENT_SESSION,authority.session);}
                    case "delegated" -> {
                        var base=f.authorityBinding;
                        f.authorityBinding=new SessionLifecycleAuthorityBinding(){
                            public SecurityIdentity ownerHint(SessionLifecycleAuthority x,AuthOperationBudget budget){return base.ownerHint(x,budget);}
                            public SessionAuthorization requireCurrent(AuthTransaction tx,AccountIssueLease l,SessionLifecycleAuthority x){
                                var g=base.requireCurrent(tx,l,x);return new SessionAuthorization(g.securityContextId(),BOB,ALICE,g.capabilities(),g.currentSession(),g.validFrom(),g.validUntil());
                            }
                        };f.coordinator=f.newCoordinator();
                    }
                }
                var before=f.observe();var out=f.logout(input,c);
                assertNotEquals(SessionLifecycleOutcome.Status.CONFIRMED,out.status());assertEquals(before,f.observe());
            }finally{Arrays.fill(a,'\0');Arrays.fill(b,'\0');}
        }
    }
    @Test void wrongThreadStillRetiresActualAuthority() throws Exception {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var a=f.issue(ALICE,Optional.empty());var before=f.observe();var pool=Executors.newSingleThreadExecutor();
            try{
                var out=pool.submit(()->f.logout(a,f.all())).get(5,TimeUnit.SECONDS);
                assertEquals(SessionLifecycleOutcome.Reason.INVALID_CAPABILITY,out.reason());assertTrue(a.retired);assertEquals(before,f.observe());
            }finally{pool.shutdownNow();}
        }
    }
    @Test void cancellationDuringAuthorizationRollsBack() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var a=f.issue(ALICE,Optional.empty());var before=f.observe();
            f.hook=p->{if(p==Point.AUTHORIZED)a.cancelled=true;};
            assertEquals(SessionLifecycleOutcome.Status.DENIED,f.logout(a,f.all()).status());assertEquals(before,f.observe());assertTrue(a.retired);
        }
    }
    @ParameterizedTest @EnumSource(value=Point.class,names={"HINT","ORDER","AFTER_APPEND","ACK","RETIRED"})
    void timeoutKeepsDestination(Point point) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var before=f.observe();f.hook=p->{if(p==point)f.exhaust();};
            var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
            assertEquals((point==Point.ACK||point==Point.RETIRED)?SessionLifecycleOutcome.Status.FAILED_AFTER_COMMIT:SessionLifecycleOutcome.Status.FAILED_BEFORE_COMMIT,out.status());
            assertEquals(SessionLifecycleOutcome.Reason.BUDGET_EXHAUSTED,out.reason());
            if(point!=Point.ACK&&point!=Point.RETIRED)assertEquals(before,f.observe());else assertEquals(1,f.observe().receipts().size());
        }
    }
    @Test void cancellationExceptionIsSafeAndNoWrites() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var before=f.observe();f.hook=p->{if(p==Point.BEFORE_CLOSE)throw new CancellationException("private-sentinel");};
            var out=f.logout(f.issue(ALICE,Optional.empty()),f.all());
            assertEquals(SessionLifecycleOutcome.Reason.CANCELLED,out.reason());assertEquals(before,f.observe());
            assertFalse(out.toString().contains("private-sentinel"));
        }
    }
    @Test void interruptBeforeEntryDoesNotConsumeUnit() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var a=f.issue(ALICE,Optional.empty());Thread.currentThread().interrupt();
            try{assertEquals(SessionLifecycleOutcome.Reason.CANCELLED,f.logout(a,f.all()).reason());}
            finally{Thread.interrupted();}
            assertTrue(a.retired);assertEquals(0,f.counts().units());
        }
    }
    @Test void nullInputsAndClockFailureStillRetire() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var a=f.issue(ALICE,Optional.empty());assertEquals(SessionLifecycleOutcome.Status.DENIED,f.logout(a,null).status());assertTrue(a.retired);
            assertEquals(SessionLifecycleOutcome.Status.DENIED,f.logout(null,f.all()).status());
            Clock broken=new Clock(){public ZoneId getZone(){return ZoneOffset.UTC;}public Clock withZone(ZoneId z){return this;}public Instant instant(){throw new IllegalStateException("private");}};
            f.coordinator=new DefaultTransactionalSessionLifecycle(f.policy,f.authorityBinding,f.units,f.accounts,f.store,f.revisions,f.journal,f.order,f.observer,broken,f.nanos);
            var b=f.issue(ALICE,Optional.empty());assertEquals(SessionLifecycleOutcome.Reason.INVALID_TIME,f.logout(b,f.all()).reason());assertTrue(b.retired);
        }
    }
    @Test void monotonicWrapAllowedBackwardRejected() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            AtomicLong tick=new AtomicLong(Long.MAX_VALUE-5);f.nanos=()->tick.getAndIncrement();f.coordinator=f.newCoordinator();
            confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
        }
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            AtomicLong tick=new AtomicLong(100);f.nanos=()->tick.getAndDecrement();f.coordinator=f.newCoordinator();
            var a=f.issue(ALICE,Optional.empty());assertEquals(SessionLifecycleOutcome.Reason.INTEGRITY_FAILURE,f.logout(a,f.all()).reason());assertTrue(a.retired);
        }
    }
    @Test void duplicateCallbackAndMissingCallbackCannotConfirm() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            AuthUnitOfWork doubled=new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> work){
                return f.units.committed(b,tx->{work.apply(tx);return work.apply(tx);});}};
            var before=f.observe();
            f.coordinator=new DefaultTransactionalSessionLifecycle(f.policy,f.authorityBinding,doubled,f.accounts,f.store,f.revisions,f.journal,f.order,f.observer,f.clock,f.nanos);
            assertNotEquals(SessionLifecycleOutcome.Status.CONFIRMED,f.logout(f.issue(ALICE,Optional.empty()),f.all()).status());assertEquals(before,f.observe());
            AuthUnitOfWork empty=new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> work){return null;}};
            f.coordinator=new DefaultTransactionalSessionLifecycle(f.policy,f.authorityBinding,empty,f.accounts,f.store,f.revisions,f.journal,f.order,f.observer,f.clock,f.nanos);
            assertEquals(SessionLifecycleOutcome.Status.FAILED_AFTER_COMMIT,f.logout(f.issue(ALICE,Optional.empty()),f.all()).status());
        }
    }
    @Test void operationCollisionHasNoEffects() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var c=f.all();confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),c));var before=f.observe();
            var collision=new SessionLifecycleCommand(c.operationId(),CONTEXT,BOB,c.operation(),c.target());
            var out=f.logout(f.issue(BOB,Optional.empty()),collision);
            assertEquals(SessionLifecycleOutcome.Status.DENIED,out.status());assertEquals(SessionLifecycleOutcome.Reason.OPERATION_CONFLICT,out.reason());assertEquals(before,f.observe());
        }
    }
    @ParameterizedTest @ValueSource(booleans={false,true})
    void accessProfilesKeepLocalAndInvalidateGlobally(boolean v2) {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            if(v2)f.useV2();var out=f.login(ALICE);
            try(var pair=out.credentials().orElseThrow()){
                char[] r=pair.refreshToken();
                try{
                    assertNotNull(f.verifyAccess(pair.accessToken(),v2));var id=f.session(r);
                    confirmed(f,f.logout(f.issue(ALICE,Optional.of(id)),f.command(ALICE,SessionLifecycleCommand.Operation.CURRENT_SESSION,Optional.of(id))));
                    assertNotNull(f.verifyAccess(pair.accessToken(),v2));
                    confirmed(f,f.logout(f.issue(ALICE,Optional.empty()),f.all()));
                    assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,()->f.verifyAccess(pair.accessToken(),v2)).failure());
                }finally{Arrays.fill(r,'\0');}
            }
        }
    }
    @Test void rotatedRemainsEligibleAfterClosureRevokedIsOrdinaryAndExpiryWins() {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] old=login(f,ALICE),next=refresh(f,old);
            try{
                var id=f.session(next);var lifetime=f.observe().lifetimes().get(id);
                confirmed(f,f.logout(f.issue(ALICE,Optional.of(id)),f.command(ALICE,SessionLifecycleCommand.Operation.CURRENT_SESSION,Optional.of(id))));
                assertEquals(AuthenticationOutcome.Reason.REFRESH_REVOKED,f.refresh(next).reason());
                assertEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,f.refresh(old).status());
                var marked=f.observe();assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,f.refresh(old).status());assertEquals(marked,f.observe());
                assertEquals(lifetime,f.observe().lifetimes().get(id));
                f.elapse(Duration.ofSeconds(60));assertEquals(AuthenticationOutcome.Reason.REFRESH_EXPIRED,f.refresh(next).reason());
            }finally{Arrays.fill(old,'\0');Arrays.fill(next,'\0');}
        }
    }
}
