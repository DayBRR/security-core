package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.lifecycle.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.function.Supplier;
import java.util.stream.Stream;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.LogoutCoordinatorContract.*;
import static org.junit.jupiter.api.Assertions.*;

class SessionLogoutConcurrencyTest {
    enum Race { LOCAL_REFRESH, GLOBAL_REFRESH, GLOBAL_LOGIN, LOCAL_LOCAL, GLOBAL_SAME_ID,
        GLOBAL_DIFFERENT_IDS, LOCAL_GLOBAL, LOGOUT_REPLAY, DIFFERENT_ACCOUNTS }
    static Stream<Arguments> orders(){return Arrays.stream(Race.values()).flatMap(r->Stream.of(Arguments.of(r,false),Arguments.of(r,true)));}
    static void await(CountDownLatch latch) {
        try{assertTrue(latch.await(5,TimeUnit.SECONDS),"[BARRIER]");}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}
    }
    static Object completeAuth(AuthenticationOutcome result) {
        result.credentials().ifPresent(AuthorizedCredentials::close);return result.status();
    }
    static SessionLifecycleOutcome logout(ReferenceLogoutCoordinatorFixture f,SessionLifecycleCommand c) {
        return f.logout(f.issue(c.owner(),c.operation()==SessionLifecycleCommand.Operation.CURRENT_SESSION?c.target():Optional.empty()),c);
    }
    static List<Object> race(ReferenceLogoutCoordinatorFixture f,Supplier<Object> first,Supplier<Object> second) throws Exception {
        var prepared=new CountDownLatch(1);var contender=new CountDownLatch(1);var release=new CountDownLatch(1);
        var pool=Executors.newFixedThreadPool(2);
        try {
            var a=pool.submit(()->{f.next(Mode.ACK,null,p->{if(p==Point.BEFORE_COMMIT){prepared.countDown();await(release);}});return first.get();});
            await(prepared);
            var b=pool.submit(()->{f.next(Mode.ACK,null,p->{if(p==Point.ACQUIRE)contender.countDown();});return second.get();});
            await(contender);assertFalse(a.isDone(),"[ACK]");release.countDown();
            return List.of(a.get(5,TimeUnit.SECONDS),b.get(5,TimeUnit.SECONDS));
        } finally {release.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));}
    }
    @ParameterizedTest @MethodSource("orders")
    void controlledOrders(Race which,boolean reverse) throws Exception {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            char[] original=login(f,ALICE),bob=login(f,BOB);
            char[] next=which==Race.LOGOUT_REPLAY?refresh(f,original):null;
            try {
                var id=f.session(original);var bobId=f.session(bob);
                var local=f.command(ALICE,SessionLifecycleCommand.Operation.OWNED_SESSION,Optional.of(id));
                var global=f.all();
                Supplier<Object> a,b;
                switch(which) {
                    case LOCAL_REFRESH -> {a=()->logout(f,local);b=()->completeAuth(f.refresh(original));}
                    case GLOBAL_REFRESH -> {a=()->logout(f,global);b=()->completeAuth(f.refresh(original));}
                    case GLOBAL_LOGIN -> {a=()->logout(f,global);b=()->completeAuth(f.login(ALICE));}
                    case LOCAL_LOCAL -> {a=()->logout(f,local);var c=f.command(ALICE,local.operation(),local.target());b=()->logout(f,c);}
                    case GLOBAL_SAME_ID -> {a=()->logout(f,global);b=()->logout(f,global);}
                    case GLOBAL_DIFFERENT_IDS -> {a=()->logout(f,global);var c=f.all();b=()->logout(f,c);}
                    case LOCAL_GLOBAL -> {a=()->logout(f,local);b=()->logout(f,global);}
                    case LOGOUT_REPLAY -> {a=()->logout(f,local);b=()->completeAuth(f.refresh(original));}
                    case DIFFERENT_ACCOUNTS -> {a=()->logout(f,local);var c=f.command(BOB,local.operation(),Optional.of(bobId));b=()->logout(f,c);}
                    default -> throw new AssertionError();
                }
                int advances=f.advances.get();
                var results=race(f,reverse?b:a,reverse?a:b);
                for(var result:results)if(result instanceof SessionLifecycleOutcome out)assertEquals(SessionLifecycleOutcome.Status.CONFIRMED,out.status());
                var state=f.observe();
                for(var v:state.tokens().values())if(v.owner().sessionId().equals(id))assertTrue(v.sessionClosed(),"[NO-RESURRECTION]");
                boolean globalCase=EnumSet.of(Race.GLOBAL_REFRESH,Race.GLOBAL_LOGIN,Race.GLOBAL_SAME_ID,Race.GLOBAL_DIFFERENT_IDS,Race.LOCAL_GLOBAL).contains(which);
                int extra=which==Race.GLOBAL_DIFFERENT_IDS?2:globalCase||which==Race.LOGOUT_REPLAY?1:0;
                assertEquals(advances+extra,f.advances.get(),"[ADVANCES]");
                if(which==Race.GLOBAL_LOGIN) {
                    long open=state.tokens().values().stream().filter(v->v.owner().identity().equals(ALICE)&&!v.sessionClosed()).count();
                    assertEquals(0,open,"[NEW-LOGIN-BARRIER]");
                    assertEquals(reverse?AuthenticationOutcome.Status.AUTHORIZED:AuthenticationOutcome.Status.DENIED_NO_WRITES,results.get(reverse?0:1),"[LOGIN-PROOF-FENCING]");
                    assertEquals(AuthenticationOutcome.Status.AUTHORIZED,completeAuth(f.login(ALICE)),"[FRESH-LOGIN-AFTER-BARRIER]");
                }
                if(which==Race.GLOBAL_SAME_ID) {
                    assertEquals(1,state.receipts().size());assertEquals(1,state.evidence().stream().filter("LIFECYCLE"::equals).count());
                }
                if(which==Race.LOGOUT_REPLAY) {
                    assertTrue(state.tokens().get(f.digest(original)).replayRecorded());
                    assertEquals(1,state.evidence().stream().filter("REPLAY_ACCOUNT"::equals).count());
                }
                if(which==Race.DIFFERENT_ACCOUNTS)assertTrue(state.tokens().get(f.digest(bob)).sessionClosed());
                else assertFalse(state.tokens().get(f.digest(bob)).sessionClosed(),"[OWNER-ISOLATION]");
            }finally{Arrays.fill(original,'\0');Arrays.fill(bob,'\0');if(next!=null)Arrays.fill(next,'\0');}
        }
    }
    @Test void durableReceiptDoesNotPublishBeforeHeldAck() throws Exception {
        try(var f=new ReferenceLogoutCoordinatorFixture()) {
            var durable=new CountDownLatch(1);var release=new CountDownLatch(1);var pool=Executors.newSingleThreadExecutor();
            try{
                var result=pool.submit(()->{
                    f.next(Mode.ACK,null,p->{if(p==Point.DURABLE){durable.countDown();await(release);}});
                    return logout(f,f.all());
                });
                await(durable);assertEquals(1,f.observe().receipts().size());assertEquals(0,f.counts().observations());
                assertFalse(result.isDone(),"[ACK] result unavailable despite durable receipt");
                release.countDown();assertEquals(SessionLifecycleOutcome.Status.CONFIRMED,result.get(5,TimeUnit.SECONDS).status());
            }finally{release.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));}
        }
    }
}
