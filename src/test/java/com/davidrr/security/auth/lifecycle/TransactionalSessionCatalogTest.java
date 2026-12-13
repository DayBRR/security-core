package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.lifecycle.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.ReferenceCatalogFixture.all;
import static org.junit.jupiter.api.Assertions.*;

class TransactionalSessionCatalogTest {
    static SessionCatalogException rejected(SessionCatalogException.Reason reason,org.junit.jupiter.api.function.Executable action) {
        var e=assertThrows(SessionCatalogException.class,action);assertEquals(reason,e.reason());assertNull(e.getCause());return e;
    }
    static void seed(ReferenceCatalogFixture f) {
        for(String id:List.of("A","B","C","D"))f.insert(id,ALICE,START,START.plusSeconds(60));
    }
    @Test void boundedOrderingAndTieBreakSourceContract(){try(var f=new ReferenceCatalogFixture()){SessionCatalogContract.boundedOrdered(f);}}
    @Test void noCrossAccountSourceContract(){try(var f=new ReferenceCatalogFixture()){SessionCatalogContract.noForeignRows(f);}}
    @ParameterizedTest @ValueSource(ints={1,2,3,4,10})
    void pageSizesAndReplayOfSameCursor(int size) {
        try(var f=new ReferenceCatalogFixture()) {
            seed(f);var ids=new ArrayList<String>();Optional<String> cursor=Optional.empty();
            do{
                var p=f.page(ALICE,size,cursor,all());assertTrue(p.entries().size()<=size);
                ids.addAll(p.entries().stream().map(e->e.id().value()).toList());cursor=p.nextCursor();
            }while(cursor.isPresent());
            assertEquals(List.of("A","B","C","D"),ids);
            var first=f.page(ALICE,1,Optional.empty(),all());
            assertEquals(f.page(ALICE,1,first.nextCursor(),all()),f.page(ALICE,1,first.nextCursor(),all()));
        }
    }
    @Test void explicitAggregateFiltersClosureDominatesAndRotationIsNotClosure() {
        try(var f=new ReferenceCatalogFixture()) {
            char[] original=f.login(ALICE),next=null;
            try {
                next=LogoutCoordinatorContract.refresh(f.real,original);
                var p=f.page(ALICE,10,Optional.empty(),all());
                assertEquals(1,p.entries().size());assertEquals(SessionCatalogState.ACTIVE,p.entries().get(0).state());
                f.logout(f.real.session(next),false);
                var closed=f.page(ALICE,10,Optional.empty(),new SessionCatalogFilter(Set.of(SessionCatalogState.CLOSED)));
                assertEquals(1,closed.entries().size());assertEquals(SessionCatalogClosure.Reason.USER_LOGOUT,closed.entries().get(0).closure().orElseThrow().reason());
                assertTrue(f.page(ALICE,10,Optional.empty(),new SessionCatalogFilter(Set.of(SessionCatalogState.ACTIVE))).entries().isEmpty());
                f.real.wall=START.plusSeconds(60);
                assertEquals(SessionCatalogState.CLOSED,f.page(ALICE,10,Optional.empty(),all()).entries().get(0).state());
            }finally{Arrays.fill(original,'\0');if(next!=null)Arrays.fill(next,'\0');}
        }
    }
    @Test void expirationAtEqualityAndAbsoluteMaximumAreLogicalReadsOnly() {
        try(var f=new ReferenceCatalogFixture()) {
            f.insert("active",ALICE,START,START.plusSeconds(30));
            f.insert("expired",ALICE,START,START.plusSeconds(1));
            f.real.wall=START.plusSeconds(1);var before=f.real.observe();
            assertEquals(List.of("expired"),f.page(ALICE,10,Optional.empty(),new SessionCatalogFilter(Set.of(SessionCatalogState.EXPIRED))).entries().stream().map(e->e.id().value()).toList());
            assertEquals(before,f.real.observe(),"[READ-ONLY]");
            var row=new SessionCatalogRecord(CONTEXT,ALICE,new SessionId("max"),START,START.plusSeconds(1),START.plusSeconds(1),Optional.empty());
            assertEquals(SessionCatalogState.EXPIRED,row.stateAt(START.plusSeconds(1)));
        }
    }
    @Test void currentSessionRequiresTrustedBindingAndDoesNotMeanActive() {
        try(var f=new ReferenceCatalogFixture()) {
            char[] token=f.login(ALICE);
            try {
                var id=f.real.session(token);
                var current=f.engine().query(f.real.issue(ALICE,Optional.of(id)),f.query(ALICE,10,Optional.empty()),all());
                assertTrue(current.entries().get(0).currentSession());
                assertFalse(f.page(ALICE,10,Optional.empty(),all()).entries().get(0).currentSession());
                f.logout(id,false);
                assertTrue(f.engine().query(f.real.issue(ALICE,Optional.of(id)),f.query(ALICE,10,Optional.empty()),all()).entries().get(0).currentSession());
            }finally{Arrays.fill(token,'\0');}
        }
    }
    @ParameterizedTest @ValueSource(strings={"fake","foreign-issuer","owner","context","retired","cancelled","expired","future","transaction","capability","delegated","foreign-current"})
    void adversarialAuthorityNeverReads(String defect) {
        try(var f=new ReferenceCatalogFixture();var other=new ReferenceCatalogFixture()) {
            var a=f.real.issue(ALICE,Optional.empty());SessionLifecycleAuthority input=a;
            switch(defect) {
                case "fake"->input=()->{};
                case "foreign-issuer"->input=other.real.issue(ALICE,Optional.empty());
                case "owner"->input=f.real.issue(BOB,Optional.empty());
                case "context"->a.context="foreign";
                case "retired"->a.close();
                case "cancelled"->a.cancelled=true;
                case "expired"->a.until=START;
                case "future"->a.from=START.plusNanos(1);
                case "transaction"->f.real.prebind(a);
                case "capability"->a.capabilities=Set.of(SessionAuthorization.Capability.LOGOUT_ALL);
                case "foreign-current"->a.session=Optional.of(new SessionId("foreign"));
                case "delegated"->{
                    var base=f.binding;f.binding=new SessionLifecycleAuthorityBinding(){
                        public SecurityIdentity ownerHint(SessionLifecycleAuthority x,AuthOperationBudget b){return base.ownerHint(x,b);}
                        public SessionAuthorization requireCurrent(AuthTransaction tx,AccountIssueLease l,SessionLifecycleAuthority x){
                            var g=base.requireCurrent(tx,l,x);return new SessionAuthorization(CONTEXT,BOB,ALICE,g.capabilities(),g.currentSession(),g.validFrom(),g.validUntil());
                        }};
                }
            }
            var authority=input;assertThrows(SessionCatalogException.class,()->f.engine().query(authority,f.query(ALICE,10,Optional.empty()),all()));
            assertEquals(0,f.reads.get(),"[AUTHORITY]");if(input==a)assertTrue(a.retired,"[RETIRE]");
        }
    }
    @Test void crossThreadStillRetiresAuthority() throws Exception {
        try(var f=new ReferenceCatalogFixture()) {
            var a=f.real.issue(ALICE,Optional.empty());var pool=Executors.newSingleThreadExecutor();
            try{assertEquals(SessionCatalogException.Reason.INVALID_CAPABILITY,pool.submit(()->{
                try{f.engine().query(a,f.query(ALICE,1,Optional.empty()),all());return null;}
                catch(SessionCatalogException e){return e.reason();}
            }).get(5,TimeUnit.SECONDS));assertTrue(a.retired);assertEquals(0,f.reads.get());}
            finally{pool.shutdownNow();}
        }
    }
    @Test void withdrawalDuringReadPreventsPageAndRetiresRealAuthority() {
        try(var f=new ReferenceCatalogFixture()) {
            seed(f);var a=f.real.issue(ALICE,Optional.empty());f.hook=s->{if(s.equals("READ"))a.cancelled=true;};
            rejected(SessionCatalogException.Reason.DENIED,()->f.engine().query(a,f.query(ALICE,1,Optional.empty()),all()));
            assertEquals(1,f.reads.get());assertTrue(a.retired);
        }
    }
    @ParameterizedTest @ValueSource(strings={"owner","context","duplicate","reverse","filter","oversize","future","null"})
    void corruptProjectionFailsClosed(String defect) {
        try(var f=new ReferenceCatalogFixture()) {
            seed(f);f.transform=rows->switch(defect){
                case "owner"->List.of(new SessionCatalogRecord(CONTEXT,BOB,new SessionId("foreign"),START,START.plusSeconds(120),START.plusSeconds(60),Optional.empty()));
                case "context"->List.of(new SessionCatalogRecord("other",ALICE,new SessionId("foreign"),START,START.plusSeconds(120),START.plusSeconds(60),Optional.empty()));
                case "duplicate"->List.of(rows.get(0),rows.get(0));
                case "reverse"->List.of(rows.get(1),rows.get(0));
                case "filter"->List.of(new SessionCatalogRecord(CONTEXT,ALICE,new SessionId("closed"),START,START.plusSeconds(120),START.plusSeconds(60),Optional.of(new SessionCatalogClosure(START,SessionCatalogClosure.Reason.SECURITY))));
                case "oversize"->List.of(rows.get(0),rows.get(1),rows.get(1));
                case "future"->List.of(new SessionCatalogRecord(CONTEXT,ALICE,new SessionId("future"),START.plusSeconds(1),START.plusSeconds(120),START.plusSeconds(60),Optional.empty()));
                default->null;
            };
            rejected(SessionCatalogException.Reason.INVALID_RESULT,()->f.page(ALICE,1,Optional.empty(),new SessionCatalogFilter(Set.of(SessionCatalogState.ACTIVE))));
        }
    }
    @ParameterizedTest @EnumSource(value=LogoutCoordinatorFixture.Mode.class,names={"ROLLBACK","UNKNOWN_DURABLE","UNKNOWN_NOT_DURABLE"})
    void readUowDestinationsNeverPublish(LogoutCoordinatorFixture.Mode mode) {
        try(var f=new ReferenceCatalogFixture()) {
            f.real.mode=mode;var a=f.real.issue(ALICE,Optional.empty());
            rejected(mode==LogoutCoordinatorFixture.Mode.ROLLBACK?SessionCatalogException.Reason.ROLLBACK_CONFIRMED:SessionCatalogException.Reason.COMMIT_UNKNOWN,
                    ()->f.engine().query(a,f.query(ALICE,1,Optional.empty()),all()));
            assertTrue(a.retired);assertEquals(1,f.real.counts().callbacks());
        }
    }
    @Test void errorsTimeoutCleanupAndNullInputsCannotPublishPage() {
        try(var f=new ReferenceCatalogFixture()) {
            var a=f.real.issue(ALICE,Optional.empty());
            assertThrows(SessionCatalogException.class,()->f.engine().query(a,null,all()));assertTrue(a.retired);
            f.hook=s->{if(s.equals("READ"))f.real.exhaust();};
            rejected(SessionCatalogException.Reason.TIMEOUT,()->f.page(ALICE,1,Optional.empty(),all()));
        }
        try(var f=new ReferenceCatalogFixture()){
            f.real.closeFails=true;rejected(SessionCatalogException.Reason.FAILED_AFTER_READ,()->f.page(ALICE,1,Optional.empty(),all()));
        }
        try(var f=new ReferenceCatalogFixture()){
            f.real.failure=LogoutCoordinatorFixture.Point.ACK;
            rejected(SessionCatalogException.Reason.FAILED_AFTER_READ,()->f.page(ALICE,1,Optional.empty(),all()));
        }
    }
    @Test void valuesRejectUnlimitedPagesAndInvalidMetadata() {
        try(var f=new ReferenceCatalogFixture()) {
            var p=f.real.policy;f.policy=new SessionCatalogPolicy(new SessionLifecyclePolicy(CONTEXT,p.operationTimeout(),2),Duration.ofSeconds(30));
            var a=f.real.issue(ALICE,Optional.empty());
            assertThrows(SessionCatalogException.class,()->f.engine().query(a,f.query(ALICE,3,Optional.empty()),all()));
            assertTrue(a.retired);assertEquals(0,f.reads.get());
        }
        assertThrows(IllegalArgumentException.class,()->new SessionCatalogFilter(Set.of()));
        assertThrows(IllegalArgumentException.class,()->new SessionCatalogPolicy(null,Duration.ofSeconds(1)));
        assertThrows(IllegalArgumentException.class,()->new SessionCatalogPolicy(new SessionLifecyclePolicy(CONTEXT,Duration.ofSeconds(1),1),Duration.ZERO));
        assertThrows(IllegalArgumentException.class,()->new SessionCatalogRecord(CONTEXT,ALICE,new SessionId("x"),START,START.plusSeconds(1),START.plusSeconds(2),Optional.empty()));
    }
    @Test void publicProjectionIsStrictAllowlistAndRedactsRepresentations() {
        assertEquals(Set.of("id","startedAt","absoluteExpiresAt","effectiveExpiresAt","state","closure","currentSession"),
                Arrays.stream(SessionCatalogEntry.class.getRecordComponents()).map(java.lang.reflect.RecordComponent::getName).collect(java.util.stream.Collectors.toSet()));
        assertEquals(Set.of("entries","nextCursor","observedAt"),Arrays.stream(SessionCatalogPage.class.getRecordComponents()).map(java.lang.reflect.RecordComponent::getName).collect(java.util.stream.Collectors.toSet()));
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var page=f.page(ALICE,1,Optional.empty(),all());
            assertEquals("SessionCatalogPage[REDACTED]",page.toString());
            assertEquals("SessionCatalogEntry[REDACTED]",page.entries().get(0).toString());
            byte[] raw=Base64.getUrlDecoder().decode(page.nextCursor().orElseThrow());
            String decoded=new String(raw,java.nio.charset.StandardCharsets.ISO_8859_1);
            assertFalse(decoded.contains(ALICE.subjectId()));assertFalse(decoded.contains(CONTEXT));assertFalse(decoded.contains(ALICE.namespace()));
        }
    }
    @Test void eventualPaginationAllowsLaterInsertionsAndMissesEarlierOnes() {
        try(var f=new ReferenceCatalogFixture()){
            f.insert("B",ALICE,START,START.plusSeconds(60));f.insert("D",ALICE,START,START.plusSeconds(60));
            var first=f.page(ALICE,1,Optional.empty(),all());
            f.insert("A",ALICE,START,START.plusSeconds(60));f.insert("C",ALICE,START,START.plusSeconds(60));
            var second=f.page(ALICE,1,first.nextCursor(),all());assertEquals("C",second.entries().get(0).id().value());
            f.real.wall=START.plusSeconds(1);f.insert("later",ALICE,f.real.wall,f.real.wall.plusSeconds(60));
            var third=f.page(ALICE,1,second.nextCursor(),all());assertEquals("D",third.entries().get(0).id().value());
            var fourth=f.page(ALICE,1,third.nextCursor(),all());assertEquals("later",fourth.entries().get(0).id().value());
            assertTrue(fourth.nextCursor().isEmpty());
        }
    }
    @Test void stateChangeAndCleanupBetweenPagesDoNotInventSnapshot() {
        try(var f=new ReferenceCatalogFixture()){
            seed(f);var filter=new SessionCatalogFilter(Set.of(SessionCatalogState.ACTIVE));
            var first=f.page(ALICE,1,Optional.empty(),filter);f.cleanup(new SessionId("B"));
            f.real.wall=START.plusSeconds(60);
            assertTrue(f.page(ALICE,1,first.nextCursor(),filter).entries().isEmpty());
            rejected(SessionCatalogException.Reason.INVALID_CURSOR,()->f.page(ALICE,1,first.nextCursor(),new SessionCatalogFilter(Set.of(SessionCatalogState.EXPIRED))));
        }
    }
    @Test void interruptionBeforeEntryRetiresWithoutReading() {
        try(var f=new ReferenceCatalogFixture()){
            var a=f.real.issue(ALICE,Optional.empty());Thread.currentThread().interrupt();
            try{rejected(SessionCatalogException.Reason.CANCELLED,()->f.engine().query(a,f.query(ALICE,1,Optional.empty()),all()));}
            finally{Thread.interrupted();}
            assertTrue(a.retired);assertEquals(0,f.reads.get());
        }
    }
    @ParameterizedTest @ValueSource(booleans={false,true})
    void monotonicWrappingAllowedAndReversalRejected(boolean backwards) {
        try(var f=new ReferenceCatalogFixture()){
            var ticks=new AtomicLong(backwards?100:Long.MAX_VALUE-3);f.real.nanos=backwards?ticks::getAndDecrement:ticks::getAndIncrement;
            if(backwards)rejected(SessionCatalogException.Reason.INVALID_TIME,()->f.page(ALICE,1,Optional.empty(),all()));
            else assertTrue(f.page(ALICE,1,Optional.empty(),all()).entries().isEmpty());
        }
    }
    @ParameterizedTest @EnumSource(value=AuthTransitionFailure.class,names={"COMMIT_UNKNOWN","ROLLBACK_CONFIRMED"})
    void subordinateCannotClaimReadDestination(AuthTransitionFailure code) {
        try(var f=new ReferenceCatalogFixture()){
            f.transform=rows->{throw new AuthTransitionException(code);};
            rejected(SessionCatalogException.Reason.INVALID_RESULT,()->f.page(ALICE,1,Optional.empty(),all()));
        }
    }
    @Test void duplicateCallbackAndNoCallbackCannotReturnPage() {
        try(var f=new ReferenceCatalogFixture()){
            var raw=f.real.units;
            f.units=new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> callback){
                return raw.committed(b,t->{callback.apply(t);return callback.apply(t);});}};
            rejected(SessionCatalogException.Reason.INVALID_RESULT,()->f.page(ALICE,1,Optional.empty(),all()));
            f.units=new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget b,java.util.function.Function<AuthTransaction,T> callback){return null;}};
            rejected(SessionCatalogException.Reason.FAILED_AFTER_READ,()->f.page(ALICE,1,Optional.empty(),all()));
        }
    }
    @Test void expiredCursorDuringLastPageReadNeverPublishes() {
        try(var f=new ReferenceCatalogFixture()){
            f.insert("A",ALICE,START,START.plusSeconds(60));f.insert("B",ALICE,START,START.plusSeconds(60));
            var first=f.page(ALICE,1,Optional.empty(),all());
            f.hook=s->{if(s.equals("READ"))f.real.wall=START.plusSeconds(120);};
            rejected(SessionCatalogException.Reason.FAILED_AFTER_READ,()->f.page(ALICE,1,first.nextCursor(),all()));
        }
    }
}