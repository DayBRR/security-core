package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.*;
import java.util.function.Function;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;

class AccessV2CoordinationTest {
    private static Object field(Object value,String name) {
        try{var f=value.getClass().getDeclaredField(name);f.setAccessible(true);return f.get(value);}
        catch(ReflectiveOperationException failure){throw new AssertionError("Missing private ownership field");}
    }
    private static RefreshDigest independentDigest(String context,char[] refresh) {
        byte[] ascii=new byte[refresh.length],hash=null;
        try{for(int n=0;n<refresh.length;n++)ascii[n]=(byte)refresh[n];var sha=MessageDigest.getInstance("SHA-256");sha.update("security-core:refresh:v1".getBytes(StandardCharsets.US_ASCII));sha.update((byte)0);sha.update(context.getBytes(StandardCharsets.UTF_8));sha.update((byte)0);hash=sha.digest(ascii);return new RefreshDigest(HexFormat.of().formatHex(hash));}
        catch(NoSuchAlgorithmException failure){throw new AssertionError("JCA infrastructure failed");}
        finally{Arrays.fill(ascii,(byte)0);if(hash!=null)Arrays.fill(hash,(byte)0);}
    }
    @ParameterizedTest @EnumSource(CommitMode.class)
    void loginAndRotationRespectCommitDestinationAndDestroyAllOwnedPreparedCopies(CommitMode mode) {
        for(boolean refresh:List.of(false,true))try(var f=new AccessV2Fixture<>(configuration("commit-context"),"yes","no",syntheticKey(41))) {
            char[] original=null;if(refresh)try(var pair=f.login().credentials().orElseThrow()){original=pair.refreshToken();}
            var before=f.state.observe();int callbacks=f.state.counts().callbacks();
            var raw=f.state.units();AtomicReference<Object> pending=new AtomicReference<>();AtomicReference<char[]> buffer=new AtomicReference<>();
            f.wire(new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget budget,Function<AuthTransaction,T> callback){return raw.committed(budget,t->{T result=callback.apply(t);assertFalse(result instanceof AuthenticationOutcome);assertFalse(result instanceof AuthorizedCredentials);pending.set(result);buffer.set((char[])field(result,"refresh"));return result;});}});
            f.state.commitMode(mode);
            try {
                var result=refresh?f.state.refresh(original):f.login();
                var expected=switch(mode){case CONFIRMED->AuthenticationOutcome.Status.AUTHORIZED;case ROLLBACK->AuthenticationOutcome.Status.ROLLBACK_CONFIRMED;default->AuthenticationOutcome.Status.COMMIT_UNKNOWN;};
                assertEquals(expected,result.status());assertEquals(callbacks+1,f.state.counts().callbacks());
                assertArrayEquals(new char[43],buffer.get(),"[V2-CLEANUP] prepared copy retained");assertNull(field(pending.get(),"access"));
                if(mode==CommitMode.CONFIRMED||mode==CommitMode.UNKNOWN_DURABLE)assertNotEquals(before,f.state.observe());else assertEquals(before,f.state.observe());
                if(mode==CommitMode.CONFIRMED)try(var pair=result.credentials().orElseThrow()){assertNotNull(f.reader.verify(pair.accessToken()));f.state.publish(result);}
                else{assertTrue(result.credentials().isEmpty());assertEquals(0,f.state.counts().publications());}
            }finally{if(original!=null)Arrays.fill(original,'\0');}
        }
    }
    @Test void boundedRefreshDigestAndLifetimeAreConservedAcrossRealV2Rotations() {
        try(var f=new AccessV2Fixture<>(configuration("bounded-v2"),"yes","no",syntheticKey(42))) {
            char[] current;try(var pair=f.login().credentials().orElseThrow()){current=pair.refreshToken();assertTrue(f.state.observe().tokens().containsKey(independentDigest(f.config.context(),current)));}
            var lifetime=f.state.observe().lifetimes();
            try{for(int n=0;n<2;n++){f.state.advance(Duration.ofSeconds(1));var old=independentDigest(f.config.context(),current);var result=f.state.refresh(current);
                assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());try(var pair=result.credentials().orElseThrow()){
                    assertNotNull(f.reader.verify(pair.accessToken()));assertEquals(lifetime,f.state.observe().lifetimes());assertEquals(RefreshTokenState.ROTATED,f.state.observe().tokens().get(old).state());
                    Arrays.fill(current,'\0');current=pair.refreshToken();var token=f.state.observe().tokens().get(independentDigest(f.config.context(),current));assertNotNull(token);assertEquals(RefreshTokenState.ACTIVE,token.state());assertEquals(pair.refreshExpiresAt(),token.expiresAt());
                }
            }}finally{Arrays.fill(current,'\0');}
        }
    }
    @Test void ackRetainedNeverPublishesEvenAfterDurableStateExists() throws Exception {
        for(boolean refresh:List.of(false,true))try(var f=new AccessV2Fixture<>(configuration("ack-v2"),"yes","no",syntheticKey(43))) {
            char[] original;if(refresh)try(var pair=f.login().credentials().orElseThrow()){original=pair.refreshToken();}else original=null;
            var durable=new CountDownLatch(1);var release=new CountDownLatch(1);var worker=Executors.newSingleThreadExecutor();var published=new AtomicInteger();
            f.state.hook(p->{if(p==Boundary.AFTER_DURABLE_BEFORE_ACK){durable.countDown();try{assertTrue(release.await(5,TimeUnit.SECONDS),"ACK barrier infrastructure failed");}catch(InterruptedException e){Thread.currentThread().interrupt();throw new AssertionError(e);}}});
            try{var future=worker.submit(()->{var result=refresh?f.state.refresh(original):f.login();if(result.status()==AuthenticationOutcome.Status.AUTHORIZED){f.state.publish(result);published.incrementAndGet();}return result;});
                assertTrue(durable.await(5,TimeUnit.SECONDS));assertFalse(future.isDone(),"[V2-ACK] result escaped before ACK");assertEquals(0,published.get());assertEquals(refresh?2:1,f.state.observe().tokens().size());
                release.countDown();var result=future.get(5,TimeUnit.SECONDS);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());result.credentials().orElseThrow().close();assertEquals(1,published.get());
            }finally{release.countDown();worker.shutdownNow();assertTrue(worker.awaitTermination(5,TimeUnit.SECONDS));if(original!=null)Arrays.fill(original,'\0');}
        }
    }
    @Test void accountReplayAdvancesRevisionAtomicallyAndNeverRepeatsTheIncident() {
        try(var f=new AccessV2Fixture<>(configuration("replay-v2"),"yes","no",syntheticKey(44))) {
            char[] original;try(var pair=f.login().credentials().orElseThrow()){original=pair.refreshToken();}
            try{String issued;try(var pair=f.state.refresh(original).credentials().orElseThrow()){issued=pair.accessToken();assertNotNull(f.reader.verify(issued));}
                var before=f.state.observe().accounts().get(f.state.identity()).revision();var replay=f.state.refresh(original);
                assertEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,replay.status());assertEquals(AuthenticationOutcome.Reason.REFRESH_REUSED,replay.reason());assertTrue(replay.credentials().isEmpty());
                assertNotEquals(before,f.state.observe().accounts().get(f.state.identity()).revision());assertTrue(f.state.observe().tokens().values().stream().allMatch(RefreshTokenView::sessionClosed));
                assertEquals(1,f.state.observe().evidence().stream().filter(e->e==AuthenticationEvidence.Event.REPLAY_ACCOUNT).count());
                assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,()->f.reader.verify(issued)).failure());
                f.login().credentials().orElseThrow().close();var fresh=f.state.observe();var again=f.state.refresh(original);assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,again.status());assertEquals(fresh,f.state.observe());
            }finally{Arrays.fill(original,'\0');}
        }
    }
    @Test void postAckExpiryBudgetClockAndObserverCannotBecomeUnknownOrRetry() {
        for(int fault=0;fault<4;fault++)try(var f=new AccessV2Fixture<>(configuration("after-ack-v2"),"yes","no",syntheticKey(45))) {
            char[] original;try(var pair=f.login().credentials().orElseThrow()){original=pair.refreshToken();}
            Instant start=f.state.clock().instant();int kind=fault;
            f.state.hook(p->{if(p==Boundary.AFTER_ACK){if(kind==0)f.state.time(start.plusSeconds(30));if(kind==1)f.state.exhaust();if(kind==2)f.state.time(start.minusNanos(1));}});
            var observed=new AtomicInteger();if(kind==3){f.state.observer=(status,elapsed)->{observed.incrementAndGet();throw new IllegalStateException("synthetic observer fault");};f.wire(f.state.units());}
            int callbacks=f.state.counts().callbacks();
            try{var result=f.state.refresh(original);assertEquals(callbacks+1,f.state.counts().callbacks());assertEquals(2,f.state.observe().tokens().size());
                assertEquals(kind==0?AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT:kind==3?AuthenticationOutcome.Status.AUTHORIZED:AuthenticationOutcome.Status.FAILED_AFTER_COMMIT,result.status());
                if(kind==3){assertEquals(1,observed.get());result.credentials().orElseThrow().close();}else assertTrue(result.credentials().isEmpty());
            }finally{Arrays.fill(original,'\0');}
        }
    }
}
