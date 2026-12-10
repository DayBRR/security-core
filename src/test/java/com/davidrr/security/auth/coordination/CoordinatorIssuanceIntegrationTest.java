package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.coordination.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Function;
import org.junit.jupiter.api.*;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;
import static org.junit.jupiter.api.Assertions.*;

/** Real access-v2 issuer, cryptographic verifier, codec and gate. Storage is synthetic. */
@Timeout(20)
class CoordinatorIssuanceIntegrationTest {
    private AccessV2Fixture<String> fresh(){return new AccessV2Fixture<>(configuration("final-integration"),"yes","no",syntheticKey(87));}
    static RefreshDigest independentDigest(String context,char[] refresh) {
        byte[] bytes=new byte[refresh.length],hash=null;
        try {
            for(int i=0;i<refresh.length;i++)bytes[i]=(byte)refresh[i];
            var sha=MessageDigest.getInstance("SHA-256");sha.update("security-core:refresh:v1".getBytes(StandardCharsets.US_ASCII));sha.update((byte)0);sha.update(context.getBytes(StandardCharsets.UTF_8));sha.update((byte)0);hash=sha.digest(bytes);
            return new RefreshDigest(HexFormat.of().formatHex(hash));
        }catch(NoSuchAlgorithmException failure){throw new AssertionError("JCA infrastructure failed");}
        finally{Arrays.fill(bytes,(byte)0);if(hash!=null)Arrays.fill(hash,(byte)0);}
    }
    @Test void c01c02RealLoginRotationAndReplayWithTwelveClaimsAndIndependentDigest() {
        try(var f=fresh()) {
            var login=f.login();assertEquals(AuthenticationOutcome.Status.AUTHORIZED,login.status());
            char[] original;String jwt;
            try(var pair=login.credentials().orElseThrow()) {
                jwt=pair.accessToken();original=pair.refreshToken();f.assertIndependentMac(jwt);
                var claims=f.segment(jwt,1);
                assertEquals(Set.of("iss","aud","sub","iat","exp","jti","identity_namespace","security_revision","security_revision_scheme","token_use","security_context_id","token_profile"),claims.keySet(),"[C01] closed signed profile");
                assertEquals("access-v2",claims.get("token_profile"));assertEquals(f.config.context(),claims.get("security_context_id"));
                assertEquals(f.config.issuer(),claims.get("iss"));assertEquals(f.config.audience(),claims.get("aud"));
                var snapshot=f.reader.verify(jwt).snapshot();assertEquals(f.state.identity(),snapshot.identity());assertEquals(f.state.observe().accounts().get(f.state.identity()).revision(),snapshot.revision());
                assertEquals(43,original.length);assertTrue(f.state.observe().tokens().containsKey(independentDigest(f.config.context(),original)));f.state.publish(login);
            }
            CredentialProofRetirementContract.invalid("[P01] real proof after issued login",()->f.state.binding().identity(f.state.capturedProof()));
            var limit=f.state.observe().lifetimes();var old=independentDigest(f.config.context(),original);
            try {
                var renewed=f.state.refresh(original);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,renewed.status());
                try(var pair=renewed.credentials().orElseThrow()) {
                    assertNotEquals(jwt,pair.accessToken());assertNotNull(f.reader.verify(pair.accessToken()));f.assertIndependentMac(pair.accessToken());
                    char[] successor=pair.refreshToken();try {
                        var digest=independentDigest(f.config.context(),successor);assertNotEquals(old,digest);
                        assertEquals(List.of(digest),f.state.observe().successors().get(old));
                        assertEquals(RefreshTokenState.ACTIVE,f.state.observe().tokens().get(digest).state());
                        assertEquals(f.state.observe().tokens().get(old).owner(),f.state.observe().tokens().get(digest).owner());
                    }finally{Arrays.fill(successor,'\0');}
                    assertEquals(RefreshTokenState.ROTATED,f.state.observe().tokens().get(old).state());assertEquals(limit,f.state.observe().lifetimes());f.state.publish(renewed);
                }
                assertEquals(List.of(AuthenticationEvidence.Event.LOGIN_PREPARED,AuthenticationEvidence.Event.REFRESH_PREPARED),f.state.observe().evidence());
                assertThrows(AuthStateRejectedException.class,()->f.state.units().committed(f.state.directBudget(),tx->f.issuer.prepareRefresh(tx,f.state.accounts().acquire(tx,f.state.identity()),old)),"[C02] rotated token cannot issue access");
                var replay=f.state.refresh(original);assertEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,replay.status());
                assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,()->f.reader.verify(jwt)).failure());
                assertEquals(1L,f.state.observe().advances().get(f.state.identity()));assertTrue(replay.credentials().isEmpty());
            }finally{Arrays.fill(original,'\0');}
        }
    }
    @Test void c04GenuineProofExpiredAndFakeProofAreDifferentFailures() {
        try(var f=fresh()) {
            f.state.hook(p->{if(p==Boundary.VERIFIED)f.state.expire(f.state.capturedProof());});
            var before=f.state.observe();var stale=f.login();assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,stale.status());assertTrue(stale.credentials().isEmpty());assertEquals(before,f.state.observe());
            f.state.hook(p->{});f.state.verifier=(input,budget)->new LoginCredentialVerifier.Attempt(){public CredentialIssueProof proof(){return new CredentialIssueProof(){};}public void close(){}};f.wire(f.state.units());
            var fake=f.login();assertEquals(AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,fake.status());assertEquals(AuthenticationOutcome.Reason.INVALID_CAPABILITY,fake.reason());assertEquals(before,f.state.observe());
        }
    }
    @ParameterizedTest @EnumSource(CommitMode.class)
    void c16c17PreparedBuffersDestroyedForLoginAndRefreshEveryDestination(CommitMode mode) {
        for(boolean refresh:List.of(false,true))try(var f=fresh()) {
            char[] original=refresh?CoordinatorReplayContract.login(f.state):null;var before=f.state.observe();
            var pending=new AtomicReference<Object>();var buffer=new AtomicReference<char[]>();var raw=f.state.units();
            f.wire(new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget budget,Function<AuthTransaction,T> callback){return raw.committed(budget,tx->{T r=callback.apply(tx);assertFalse(r instanceof AuthenticationOutcome);assertFalse(r instanceof AuthorizedCredentials);pending.set(r);buffer.set((char[])field(r,"refresh"));return r;});}});
            f.state.commitMode(mode);
            try {
                var result=refresh?f.state.refresh(original):f.login();var expected=switch(mode){case CONFIRMED->AuthenticationOutcome.Status.AUTHORIZED;case ROLLBACK->AuthenticationOutcome.Status.ROLLBACK_CONFIRMED;default->AuthenticationOutcome.Status.COMMIT_UNKNOWN;};assertEquals(expected,result.status());
                assertArrayEquals(new char[43],buffer.get(),"[C25] internal refresh not cleaned");assertNull(field(pending.get(),"access"));
                var op=f.state.operationObservations().stream().filter(o->o.id()==f.state.operationId()).findFirst().orElseThrow();assertEquals(1,op.callbacks());assertEquals(mode==CommitMode.CONFIRMED,op.ack());
                if(mode==CommitMode.CONFIRMED){try(var pair=result.credentials().orElseThrow()){assertNotNull(f.reader.verify(pair.accessToken()));f.state.publish(result);}}
                else {assertTrue(result.credentials().isEmpty());assertEquals(0,op.publications());}
                if(mode==CommitMode.CONFIRMED||mode==CommitMode.UNKNOWN_DURABLE)assertNotEquals(before,f.state.observe());else assertEquals(before,f.state.observe());
            }finally{if(original!=null)Arrays.fill(original,'\0');}
        }
    }
    private static Object field(Object target,String name){try{var field=target.getClass().getDeclaredField(name);field.setAccessible(true);return field.get(target);}catch(ReflectiveOperationException e){throw new AssertionError("Private ownership field missing");}}
    @Test void c20RealV2LoginAndRefreshWaitForOwnAck() throws Exception {
        try(var f=fresh()){CoordinatorPublicationContract.ackBarrier(f.state);}
        try(var f=fresh()){CoordinatorPublicationContract.refreshAckBarrier(f.state);}
    }
    @ParameterizedTest @ValueSource(ints={0,1,2,3,4})
    void c18c19c13PostAckExpiryBudgetClockOverflowObserver(int fault) {
        try(var f=fresh()) {
            char[] original=CoordinatorReplayContract.login(f.state);Instant start=f.state.clock().instant();
            f.state.hook(p->{if(p==Boundary.AFTER_ACK){if(fault==0)f.state.time(start.plusSeconds(30));if(fault==1)f.state.exhaust();if(fault==2)f.state.time(start.minusNanos(1));if(fault==3)f.state.time(Instant.MAX);}});
            if(fault==4){f.state.observer=(status,time)->{throw new IllegalStateException("synthetic observer fault");};f.wire(f.state.units());}
            try{var result=f.state.refresh(original);assertNotEquals(AuthenticationOutcome.Status.COMMIT_UNKNOWN,result.status());assertEquals(2,f.state.observe().tokens().size());
                if(fault==4){assertEquals(AuthenticationOutcome.Status.AUTHORIZED,result.status());result.credentials().orElseThrow().close();}
                else {assertEquals(fault==0||fault==3?AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT:AuthenticationOutcome.Status.FAILED_AFTER_COMMIT,result.status());assertTrue(result.credentials().isEmpty());}
            }finally{Arrays.fill(original,'\0');}
        }
    }

    /** White-box local memory fault at the constructor boundary; never a product mutation hook. */
    @Test void c19ConstructionFailureAfterKnownAckDiscardsPendingMaterial() {
        try(var f=fresh()) {
            var raw=f.state.units();var buffer=new AtomicReference<char[]>();
            f.wire(new AuthUnitOfWork(){public <T>T committed(AuthOperationBudget budget,Function<AuthTransaction,T> callback){
                T pending=raw.committed(budget,callback);char[] chars=(char[])field(pending,"refresh");buffer.set(chars);chars[0]='!';return pending;
            }});
            var result=f.login();assertEquals(AuthenticationOutcome.Status.FAILED_AFTER_COMMIT,result.status(),"[C19] constructor failure after ACK");assertEquals(AuthenticationOutcome.Reason.UNEXPECTED,result.reason());assertTrue(result.credentials().isEmpty());
            assertEquals(1,f.state.counts().commits());assertEquals(1,f.state.counts().callbacks());assertEquals(0,f.state.counts().publications());assertEquals(1,f.state.observe().tokens().size());assertArrayEquals(new char[43],buffer.get());
        }
    }
    @ParameterizedTest @ValueSource(booleans={false,true})
    void c25CleanupFailureCannotHideKnownCommit(boolean afterAck) {
        try(var f=fresh()) {
            if(afterAck) {
                var original=f.state.verifier;f.state.verifier=(input,budget)->{var owned=original.verify(input,budget);return new LoginCredentialVerifier.Attempt(){public CredentialIssueProof proof(){return owned.proof();}public void close(){owned.close();throw new IllegalStateException("synthetic cleanup fault");}};};
            } else {
                var original=f.state.secrets;f.state.secrets=new RefreshSecrets(){
                    public Secret generate(AuthOperationBudget budget){var owned=original.generate(budget);return new Secret(){public char[] copy(){return owned.copy();}public void close(){owned.close();throw new IllegalStateException("synthetic cleanup fault");}};}
                    public RefreshDigest digest(char[] input,AuthOperationBudget budget){return original.digest(input,budget);}
                };
            }
            f.wire(f.state.units());var result=f.login();
            assertEquals(afterAck?AuthenticationOutcome.Status.FAILED_AFTER_COMMIT:AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,result.status(),"[C25] cleanup changed known destination");
            assertEquals(AuthenticationOutcome.Reason.INTEGRITY_FAILURE,result.reason());assertTrue(result.credentials().isEmpty());assertEquals(afterAck?1:0,f.state.observe().tokens().size());assertFalse(result.toString().contains("synthetic cleanup fault"));
            CredentialProofRetirementContract.invalid("[P01] cleanup failure left authority",()->f.state.binding().identity(f.state.capturedProof()));
        }
    }

}
