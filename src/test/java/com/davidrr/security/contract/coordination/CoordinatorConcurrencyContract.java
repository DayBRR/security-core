package com.davidrr.security.contract.coordination;

import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import java.util.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

/** Logical serialization tests. These do not certify physical database constraints or multinode IO. */
public final class CoordinatorConcurrencyContract {
    private CoordinatorConcurrencyContract() {}
    private static void await(CountDownLatch latch) {
        try { assertTrue(latch.await(5, TimeUnit.SECONDS), "Barrier infrastructure failed"); }
        catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); throw new AssertionError(interrupted); }
    }
    public static <C> void sameDigest(CoordinatorFixture<C> f) throws Exception {
        char[] original = CoordinatorReplayContract.login(f);
        var ready = new CountDownLatch(2); var go = new CountDownLatch(1);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            f.hook(p -> { if (p == CoordinatorFixture.Boundary.ACQUIRE) { ready.countDown(); await(go); } });
            Callable<AuthenticationOutcome> work = () -> {
                var result = f.refresh(original);
                if (result.status() == AuthenticationOutcome.Status.AUTHORIZED) f.publish(result);
                return result;
            };
            var first = workers.submit(work); var second = workers.submit(work);
            await(ready); go.countDown();
            List<AuthenticationOutcome> results = List.of(first.get(8, TimeUnit.SECONDS), second.get(8, TimeUnit.SECONDS));
            assertEquals(1, results.stream().filter(r -> r.status() == AuthenticationOutcome.Status.AUTHORIZED).count(), "[C08] single winner");
            assertEquals(1, results.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED).count(), "[C08] loser must apply ACCOUNT");
            assertEquals(2, f.observe().tokens().size(), "[C08] exactly one successor");
            assertEquals(1,f.observe().successors().size(),"[C08] one consumed parent");
            assertTrue(f.observe().successors().values().stream().allMatch(v->v.size()==1),"[C08] successor edge uniqueness");
            assertEquals(1L,f.observe().advances().getOrDefault(f.identity(),0L),"[C08] durable ACCOUNT revision");
            assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed), "[C08] no resurrection");
            assertEquals(1, f.counts().publications());
            assertTrue(f.operationObservations().stream().allMatch(o -> o.callbacks() <= 1 && (o.publications() == 0 || o.ack())), "[C20] operation-specific ACK");
            results.forEach(r -> r.credentials().ifPresent(AuthorizedCredentials::close));
        } finally { go.countDown(); workers.shutdownNow(); assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS)); Arrays.fill(original, '\0'); }
    }
    public static <C> void duplicateReplay(CoordinatorFixture<C> f) throws Exception {
        char[] original = CoordinatorReplayContract.login(f);
        ExecutorService workers = Executors.newFixedThreadPool(2);
        try {
            f.refresh(original).credentials().orElseThrow().close();
            var gate = new CountDownLatch(1);
            Callable<AuthenticationOutcome> work = () -> { await(gate); return f.refresh(original); };
            var a = workers.submit(work); var b = workers.submit(work); gate.countDown();
            var outcomes = List.of(a.get(8, TimeUnit.SECONDS), b.get(8, TimeUnit.SECONDS));
            assertEquals(1, outcomes.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED).count(), "[C11] one replay effect");
            assertEquals(1, outcomes.stream().filter(r -> r.status() == AuthenticationOutcome.Status.DENIED_NO_WRITES).count());
            assertEquals(1, f.observe().evidence().stream().filter(e -> e == AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
            assertEquals(1L,f.observe().advances().getOrDefault(f.identity(),0L),"[C11] concurrent dedup durable advance");
            assertEquals(1,f.observe().attributedEvidence().stream().filter(e->e.event()==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count(),"[C11] concurrent dedup evidence");
        } finally { workers.shutdownNow(); assertTrue(workers.awaitTermination(5, TimeUnit.SECONDS)); Arrays.fill(original, '\0'); }
    }

    /** Two overlapping operations; the first holds the lease at classification while the other waits. */
    public static <C> void replayAndRotation(CoordinatorFixture<C> f,boolean replayFirst) throws Exception {
        char[] old=CoordinatorReplayContract.login(f),active=null;
        var firstClassified=new CountDownLatch(1);var secondAcquire=new CountDownLatch(1);var release=new CountDownLatch(1);
        var firstRole=new ThreadLocal<Boolean>();var pool=Executors.newFixedThreadPool(2);
        try {
            try(var pair=f.refresh(old).credentials().orElseThrow()){active=pair.refreshToken();}
            final char[] successor=active;var limits=f.observe().lifetimes();
            f.hook(p->{if(Boolean.TRUE.equals(firstRole.get()) && p==CoordinatorFixture.Boundary.AFTER_CLASSIFY){firstClassified.countDown();await(release);}
                if(!Boolean.TRUE.equals(firstRole.get()) && p==CoordinatorFixture.Boundary.ACQUIRE)secondAcquire.countDown();});
            var first=pool.submit(()->{firstRole.set(true);try{var r=f.refresh(replayFirst?old:successor);long id=f.operationId();if(r.status()==AuthenticationOutcome.Status.AUTHORIZED)f.publish(r);return Map.entry(id,r);}finally{firstRole.remove();}});
            await(firstClassified);
            var second=pool.submit(()->{var r=f.refresh(replayFirst?successor:old);return Map.entry(f.operationId(),r);});
            await(secondAcquire);assertFalse(first.isDone(),"[C22] first must await controlled release");release.countDown();
            var a=first.get(8,TimeUnit.SECONDS);var b=second.get(8,TimeUnit.SECONDS);
            try {
                assertNotEquals(a.getKey(),b.getKey(),"[C20] operation correlation");
                assertEquals(replayFirst?AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED:AuthenticationOutcome.Status.AUTHORIZED,a.getValue().status());
                assertEquals(replayFirst?AuthenticationOutcome.Status.DENIED_NO_WRITES:AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,b.getValue().status());
                assertTrue(b.getValue().credentials().isEmpty());assertEquals(limits,f.observe().lifetimes());
                assertEquals(1L,f.observe().advances().get(f.identity()));assertTrue(f.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed),"[C22] resurrection");
                for(long id:new long[]{a.getKey(),b.getKey()}) {
                    var op=f.operationObservations().stream().filter(o->o.id()==id).findFirst().orElseThrow();
                    assertEquals(1,op.callbacks());assertTrue(op.ack(),"[C20] own ACK missing");assertTrue(op.publications()==0||op.ack());
                }
            }finally{a.getValue().credentials().ifPresent(AuthorizedCredentials::close);b.getValue().credentials().ifPresent(AuthorizedCredentials::close);}
        }finally{release.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(old,'\0');if(active!=null)Arrays.fill(active,'\0');}
    }


    public static <A,B> void independentAccounts(CoordinatorFixture<A> a,CoordinatorFixture<B> b) throws Exception {
        char[] ar=CoordinatorReplayContract.login(a),br=CoordinatorReplayContract.login(b);
        var go=new CountDownLatch(1);var pool=Executors.newFixedThreadPool(2);
        try {
            var first=pool.submit(()->{await(go);var r=a.refresh(ar);if(r.status()==AuthenticationOutcome.Status.AUTHORIZED)a.publish(r);return r;});
            var second=pool.submit(()->{await(go);var r=b.refresh(br);if(r.status()==AuthenticationOutcome.Status.AUTHORIZED)b.publish(r);return r;});go.countDown();
            var one=first.get(8,TimeUnit.SECONDS);var two=second.get(8,TimeUnit.SECONDS);
            try {
                assertEquals(AuthenticationOutcome.Status.AUTHORIZED,one.status(),"[C09] A rotation");assertEquals(AuthenticationOutcome.Status.AUTHORIZED,two.status(),"[C09] B rotation");
                assertEquals(2,a.observe().tokens().size());assertEquals(2,b.observe().tokens().size());
                assertTrue(a.observe().tokens().values().stream().allMatch(t->t.owner().identity().equals(a.identity())));
                assertTrue(b.observe().tokens().values().stream().allMatch(t->t.owner().identity().equals(b.identity())));
                var unchanged=b.observe();CoordinatorReplayContract.denied(a.refresh(ar),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);assertEquals(unchanged,b.observe(),"[C09] cross-account revocation");
                assertTrue(b.observe().tokens().values().stream().anyMatch(t->t.state()==RefreshTokenState.ACTIVE));
            }finally{one.credentials().ifPresent(AuthorizedCredentials::close);two.credentials().ifPresent(AuthorizedCredentials::close);}
        }finally{go.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(ar,'\0');Arrays.fill(br,'\0');}
    }

}
