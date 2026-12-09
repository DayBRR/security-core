package com.davidrr.security.jwt.authoritative;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import com.davidrr.security.contract.coordination.ReferenceCoordinatorFixture.Configuration;
import java.time.*;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;

class AccessV2IsolationTest {
    record Local(String assertion) {}
    record Federated(long ticket) {}
    @Test void c24SameMacKeyDestinationsIdentityAndRevisionRejectOnlyForeignContextBeforeGate() {
        byte[] key=syntheticKey(81);
        try(var a=new AccessV2Fixture<>(configuration("context-A"),new Local("accepted"),new Local("rejected"),key);
            var b=new AccessV2Fixture<>(configuration("context-B"),new Federated(7),new Federated(8),key)) {
            try(var pa=a.login().credentials().orElseThrow();var pb=b.login().credentials().orElseThrow()) {
                String token=pa.accessToken(); a.assertIndependentMac(token);b.assertIndependentMac(token);
                assertEquals(a.issue.audience(),b.issue.audience()); assertEquals(a.verification.issuer(),b.verification.issuer());
                assertEquals(a.state.identity(),b.state.identity());
                assertEquals(a.state.observe().accounts().get(a.state.identity()).revision(),b.state.observe().accounts().get(b.state.identity()).revision());
                assertEquals("context-A",a.crypto.verify(token).claims().get("security_context_id"));
                assertNotNull(a.reader.verify(token));assertNotNull(b.reader.verify(pb.accessToken()));b.accountReads.set(0);
                tokenInvalid(()->b.reader.verify(token));assertEquals(0,b.accountReads.get(),"[C24] reject context before gate");
                a.accountReads.set(0);tokenInvalid(()->a.reader.verify(pb.accessToken()));assertEquals(0,a.accountReads.get());
            }
        }finally{Arrays.fill(key,(byte)0);}
    }
    @Test void destinationIsolationWithSharedKeyChangesOnlyOneParameter() {
        var base=configuration("same-context");byte[] key=syntheticKey(12);
        for(boolean issuer:List.of(false,true)) {
            var other=new Configuration(base.context(),base.namespace(),base.subject(),base.scheme(),base.kid(),base.timeout(),base.refreshTtl(),base.maximum(),base.replayWindow(),base.margin(),base.accessTtl(),issuer?"other-issuer":base.issuer(),issuer?base.audience():"other-audience");
            try(var a=new AccessV2Fixture<>(base,"yes","no",key);var b=new AccessV2Fixture<>(other,"yes","no",key);var pair=a.login().credentials().orElseThrow()) {
                b.assertIndependentMac(pair.accessToken());tokenInvalid(()->b.reader.verify(pair.accessToken()));assertEquals(0,b.accountReads.get());
            }
        }
        Arrays.fill(key,(byte)0);
    }
    @Test void refreshV1RetainsContextualDigestAndUnknownForeignPresentationHasNoEffects() {
        try(var a=new AccessV2Fixture<>(configuration("refresh-A"),"yes","no",syntheticKey(10));var b=new AccessV2Fixture<>(configuration("refresh-B"),"yes","no",syntheticKey(11))) {
            char[] ra,rb;try(var pa=a.login().credentials().orElseThrow();var pb=b.login().credentials().orElseThrow()){ra=pa.refreshToken();rb=pb.refreshToken();}
            try {
                assertFalse(Arrays.equals(ra,rb),"Synthetic authorities use independent sample streams");
                assertNotEquals(a.state.secrets().digest(ra,a.state.directBudget()),b.state.secrets().digest(ra,b.state.directBudget()));
                var before=b.state.observe();var rejected=b.state.refresh(ra);
                assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,rejected.status());assertEquals(AuthenticationOutcome.Reason.REFRESH_INVALID,rejected.reason());assertTrue(rejected.credentials().isEmpty());assertEquals(before,b.state.observe());
            } finally {Arrays.fill(ra,'\0');Arrays.fill(rb,'\0');}
        }
    }
    @Test void distinctKeysAreAnAdditionalDefense() {
        try(var a=new AccessV2Fixture<>(configuration("same-context"),"yes","no",syntheticKey(1));var b=new AccessV2Fixture<>(configuration("same-context"),"yes","no",syntheticKey(2));var pair=a.login().credentials().orElseThrow()) {
            a.assertIndependentMac(pair.accessToken());tokenInvalid(()->b.reader.verify(pair.accessToken()));assertEquals(0,b.accountReads.get());
        }
    }
    @Test void v1AndV2ReadersAreDisjointEvenWithIdenticalKeysAndDestinations() {
        try(var f=new AccessV2Fixture<>(configuration("same-context"),"yes","no",syntheticKey(3))) {
            f.useV1();try(var p=f.login().credentials().orElseThrow()) {
                var old=new JwtCryptographicVerifier(f.v1Policy(),(kid,alg)->f.key,f.state.clock());assertNotNull(old.verify(p.accessToken()));
                f.assertIndependentMac(p.accessToken());tokenInvalid(()->f.reader.verify(p.accessToken()));
                tokenInvalid(()->new StrictAccessV2IdentityClaimsCodec(f.config.context(),Set.of("counter-v1")).decode(old.verify(p.accessToken())));
            }
            f.useV2();try(var p=f.login().credentials().orElseThrow()) {
                assertNotNull(f.reader.verify(p.accessToken()));f.assertIndependentMac(p.accessToken());
                tokenInvalid(()->new JwtCryptographicVerifier(f.v1Policy(),(kid,alg)->f.key,f.state.clock()).verify(p.accessToken()));
            }
        }
    }
    @Test void consumersAlternateRunSimultaneouslyAndReplayCannotAffectOtherAuthority() throws Exception {
        var ca=configuration("consumer-A");var cb=new Configuration("consumer-B","other-namespace","other-subject","generation-v1",Optional.empty(),Duration.ofSeconds(15),Duration.ofSeconds(80),Duration.ofSeconds(180),Duration.ofSeconds(25),Duration.ofSeconds(1),Duration.ofSeconds(45),"issuer-B","audience-B");
        try(var a=new AccessV2Fixture<>(ca,new Local("ok"),new Local("bad"),syntheticKey(7));var b=new AccessV2Fixture<>(cb,new Federated(1),new Federated(2),syntheticKey(8))) {
            char[] ra,rb;try(var pa=a.login().credentials().orElseThrow();var pb=b.login().credentials().orElseThrow()) {ra=pa.refreshToken();rb=pb.refreshToken();}
            var pool=Executors.newFixedThreadPool(2);var start=new CountDownLatch(1);
            try {
                var fa=pool.submit(()->{assertTrue(start.await(5,TimeUnit.SECONDS));return a.state.refresh(ra);});
                var fb=pool.submit(()->{assertTrue(start.await(5,TimeUnit.SECONDS));return b.state.refresh(rb);});start.countDown();
                var oa=fa.get(8,TimeUnit.SECONDS);var ob=fb.get(8,TimeUnit.SECONDS);
                try(var pa=oa.credentials().orElseThrow();var pb=ob.credentials().orElseThrow()) {
                    assertEquals(30,Duration.between(a.state.clock().instant(),pa.accessExpiresAt()).getSeconds());
                    assertEquals(45,Duration.between(b.state.clock().instant(),pb.accessExpiresAt()).getSeconds());
                    tokenInvalid(()->b.reader.verify(pa.accessToken()));
                    var before=b.state.observe();var replay=a.state.refresh(ra);
                    assertEquals(AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED,replay.status());assertEquals(before,b.state.observe());
                    assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,()->a.reader.verify(pa.accessToken())).failure());
                    assertNotNull(b.reader.verify(pb.accessToken()));
                    char[] presented=pb.refreshToken();try{var renewed=b.state.refresh(presented);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,renewed.status());renewed.credentials().orElseThrow().close();}finally{Arrays.fill(presented,'\0');}
                }
            }finally{start.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,TimeUnit.SECONDS));Arrays.fill(ra,'\0');Arrays.fill(rb,'\0');}
        }
    }
}
