package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.contract.lifecycle.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.stream.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static com.davidrr.security.contract.lifecycle.ReferenceLogoutCoordinatorFixture.*;
import static com.davidrr.security.contract.lifecycle.ReferenceCatalogFixture.all;
import static org.junit.jupiter.api.Assertions.*;

class SessionCatalogConcurrencyTest {
    enum Writer { LOCAL_LOGOUT, GLOBAL_LOGOUT, REFRESH, LOGIN, EXPIRY, CLEANUP, OTHER_ACCOUNT }
    static Stream<Arguments> orders(){return Arrays.stream(Writer.values()).flatMap(w->Stream.of(Arguments.of(w,false),Arguments.of(w,true)));}
    static void await(CountDownLatch latch){
        try{assertTrue(latch.await(5,TimeUnit.SECONDS),"[BARRIER]");}
        catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}
    }
    @ParameterizedTest @MethodSource("orders") @Timeout(20)
    void accountOrderedPageAgainstRealWriters(Writer writer,boolean writerFirst) throws Exception {
        try(var f=new ReferenceCatalogFixture()){
            char[] original=f.login(ALICE);var id=f.real.session(original);
            var held=new CountDownLatch(1);var contender=new CountDownLatch(1);var release=new CountDownLatch(1);
            var pool=Executors.newFixedThreadPool(2);
            Runnable change=()->{
                switch(writer){
                    case LOCAL_LOGOUT->f.logout(id,false);
                    case GLOBAL_LOGOUT->f.logout(id,true);
                    case REFRESH->{var result=f.real.refresh(original);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());result.credentials().orElseThrow().close();}
                    case LOGIN->{char[] fresh=f.login(ALICE);Arrays.fill(fresh,'\0');}
                    case OTHER_ACCOUNT->{char[] fresh=f.login(BOB);Arrays.fill(fresh,'\0');}
                    case EXPIRY->f.ordered(ALICE,()->f.real.wall=START.plusSeconds(60));
                    case CLEANUP->f.ordered(ALICE,()->f.cleanup(id));
                }
            };
            try{
                Future<?> first;Future<?> second;AtomicReference<SessionCatalogPage> page=new AtomicReference<>();
                if(writerFirst){
                    var once=new AtomicBoolean();f.real.hook=p->{if(p==LogoutCoordinatorFixture.Point.BEFORE_COMMIT&&once.compareAndSet(false,true)){held.countDown();await(release);}};
                    first=pool.submit(change);await(held);
                    f.hook=s->{if(s.equals("ACQUIRE"))contender.countDown();};
                    second=pool.submit(()->page.set(f.page(ALICE,10,Optional.empty(),all())));
                }else{
                    f.hook=s->{if(s.equals("READ")){held.countDown();await(release);}};
                    first=pool.submit(()->page.set(f.page(ALICE,10,Optional.empty(),all())));await(held);
                    f.real.hook=p->{if(p==LogoutCoordinatorFixture.Point.ACQUIRE)contender.countDown();};
                    second=pool.submit(change);
                }
                await(contender);assertFalse(first.isDone());assertFalse(second.isDone(),"[ORDER] competing writer/read escaped account lock");
                release.countDown();first.get(5,TimeUnit.SECONDS);second.get(5,TimeUnit.SECONDS);
                var result=page.get();assertNotNull(result);
                int expected=writerFirst&&writer==Writer.CLEANUP?0:writerFirst&&writer==Writer.LOGIN?2:1;
                assertEquals(expected,result.entries().size(),"[PAGE-CONSISTENCY]");
                if(expected>0){
                    var entry=result.entries().stream().filter(e->e.id().equals(id)).findFirst().orElseThrow();
                    var state=!writerFirst?SessionCatalogState.ACTIVE:switch(writer){
                        case LOCAL_LOGOUT,GLOBAL_LOGOUT->SessionCatalogState.CLOSED;
                        case EXPIRY->SessionCatalogState.EXPIRED;
                        default->SessionCatalogState.ACTIVE;
                    };
                    assertEquals(state,entry.state(),"[PAGE-CONSISTENCY]");
                }
            }finally{release.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(original,'\0');}
        }
    }
    @Test @Timeout(20) void authorityRetiredByAnotherThreadWhilePageIsBlocked() throws Exception {
        try(var f=new ReferenceCatalogFixture()){
            var inside=new CountDownLatch(1);var release=new CountDownLatch(1);var handle=new AtomicReference<ReferenceLogoutCoordinatorFixture.Authority>();
            f.hook=s->{if(s.equals("READ")){inside.countDown();await(release);}};
            var pool=Executors.newSingleThreadExecutor();
            try{
                var result=pool.submit(()->{
                    var authority=f.real.issue(ALICE,Optional.empty());handle.set(authority);
                    return assertThrows(SessionCatalogException.class,()->f.engine().query(authority,f.query(ALICE,1,Optional.empty()),all())).reason();
                });
                await(inside);handle.get().close();release.countDown();
                assertEquals(SessionCatalogException.Reason.INVALID_CAPABILITY,result.get(5,TimeUnit.SECONDS));
                assertTrue(handle.get().retired);
            }finally{release.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));}
        }
    }
}
