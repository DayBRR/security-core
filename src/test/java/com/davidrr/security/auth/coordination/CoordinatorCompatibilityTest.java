package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import com.davidrr.security.contract.coordination.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.configuration;

/** Recovered IV trust-domain scenario. Real v2 issuer/MAC/reader and synthetic transaction authority. */
class CoordinatorCompatibilityTest {
    @Test void c24SharedKeyOnlySecurityContextChangesMustRejectForeignToken() {
        byte[] key=new byte[48]; Arrays.fill(key,(byte)0x53);
        try(var a=new AccessV2Fixture<>(configuration("isolated-test-context-A"),"accepted","rejected",key);
            var b=new AccessV2Fixture<>(configuration("isolated-test-context-B"),"accepted","rejected",key)) {
            var oa=a.login(); var ob=b.login();
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED,oa.status());
            assertEquals(AuthenticationOutcome.Status.AUTHORIZED,ob.status());
            try(var pa=oa.credentials().orElseThrow(); var pb=ob.credentials().orElseThrow()) {
                assertNotEquals(a.verification.securityContextId(),b.verification.securityContextId());
                assertEquals(a.verification.issuer(),b.verification.issuer());
                assertEquals(a.verification.audiences(),b.verification.audiences());
                assertEquals(a.issue.audience(),b.issue.audience());
                assertEquals(a.state.identity(),b.state.identity());
                assertEquals(a.state.observe().accounts().get(a.state.identity()).revision(),b.state.observe().accounts().get(b.state.identity()).revision());
                assertEquals(a.config.context(),a.crypto.verify(pa.accessToken()).claims().get("security_context_id"));
                assertEquals(b.config.context(),b.crypto.verify(pb.accessToken()).claims().get("security_context_id"));
                for(String token:List.of(pa.accessToken(),pb.accessToken())) { a.assertIndependentMac(token); b.assertIndependentMac(token); }
                assertNotNull(a.reader.verify(pa.accessToken())); assertNotNull(b.reader.verify(pb.accessToken()));
                b.accountReads.set(0);
                assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,()->b.reader.verify(pa.accessToken())).failure(),"[C24] reject A context before B authority");
                assertEquals(0,b.accountReads.get(),"[C24] no B account lookup");
                a.accountReads.set(0);
                assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,()->a.reader.verify(pb.accessToken())).failure(),"[C24] reject B context before A authority");
                assertEquals(0,a.accountReads.get(),"[C24] no A account lookup");
            }
        } finally { Arrays.fill(key,(byte)0); }
    }
    @Test void c24SharedKeyDifferentIssuerOrAudienceRejectsForeignToken() {
        byte[] key=new byte[48]; Arrays.fill(key,(byte)0x53);
        var c=configuration("same-test-context");
        try {
            for(boolean issuer:List.of(true,false)) {
                var other=new ReferenceCoordinatorFixture.Configuration(c.context(),c.namespace(),c.subject(),c.scheme(),c.kid(),c.timeout(),c.refreshTtl(),c.maximum(),c.replayWindow(),c.margin(),c.accessTtl(),issuer?"other-issuer":c.issuer(),issuer?c.audience():"other-audience");
                try(var a=new AccessV2Fixture<>(c,"accepted","rejected",key);var b=new AccessV2Fixture<>(other,"accepted","rejected",key);
                    var pair=a.login().credentials().orElseThrow()) {
                    b.assertIndependentMac(pair.accessToken()); assertNotNull(a.reader.verify(pair.accessToken()));
                    assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,()->b.reader.verify(pair.accessToken())).failure());
                    assertEquals(0,b.accountReads.get());
                }
            }
        } finally { Arrays.fill(key,(byte)0); }
    }
    @Test void recoveredReplayObservesDurableLinksEvidenceAndOwnOperationAck() {
        byte[] key=new byte[48];Arrays.fill(key,(byte)0x65);
        try(var f=new AccessV2Fixture<>(configuration("recovered-replay"),"accepted","rejected",key)) {
            CoordinatorReplayContract.accountAndDedup(f.state);
            var durable=f.state.observe();
            assertEquals(1,durable.successors().size(),"[C02] durable consumed-to-successor edge");
            durable.successors().forEach((old,next)-> {
                assertEquals(1,next.size(),"[C02] one successor");
                assertTrue(durable.tokens().containsKey(old));assertTrue(durable.tokens().containsKey(next.get(0)));
                assertEquals(durable.tokens().get(old).owner(),durable.tokens().get(next.get(0)).owner());
            });
            var first=f.state.login(f.state.good());long firstId=f.state.operationId();
            var second=f.state.login(f.state.good());long secondId=f.state.operationId();
            try(var p1=first.credentials().orElseThrow();var p2=second.credentials().orElseThrow()) {
                f.state.publish(first);f.state.publish(second);
                var ops=f.state.operationObservations();
                for(long id:new long[]{firstId,secondId}) {
                    var op=ops.stream().filter(o->o.id()==id).findFirst().orElseThrow();
                    assertTrue(op.ack());assertTrue(op.durable());assertEquals(1,op.callbacks());
                    assertEquals(1,op.publications());assertEquals(1,op.attempts());assertEquals(0,op.partialAttempts());
                    assertEquals(AuthenticationOutcome.Status.AUTHORIZED,op.publicStatus());
                    assertEquals(AuthenticationOutcome.Reason.NONE,op.publicReason());
                }
            }
        } finally {Arrays.fill(key,(byte)0);}
    }

    record LocalCredential(String assertion) {}
    record FederatedCredential(long assertion) {}
    @Test @org.junit.jupiter.api.Timeout(20)
    void c09c24IndependentConsumersAlternateAndRunConcurrently() throws Exception {
        var aConfig=configuration("independent-A");var base=configuration("independent-B");
        var bConfig=new ReferenceCoordinatorFixture.Configuration(base.context(),"other-namespace","other-identity","generation-v1",Optional.empty(),java.time.Duration.ofSeconds(15),java.time.Duration.ofSeconds(80),java.time.Duration.ofSeconds(180),java.time.Duration.ofSeconds(25),java.time.Duration.ofSeconds(1),java.time.Duration.ofSeconds(45),"issuer-B","audience-B");
        byte[] ka=new byte[48],kb=new byte[48];Arrays.fill(ka,(byte)0x21);Arrays.fill(kb,(byte)0x42);
        try(var a=new AccessV2Fixture<>(aConfig,new LocalCredential("yes"),new LocalCredential("no"),ka);
            var b=new AccessV2Fixture<>(bConfig,new FederatedCredential(7),new FederatedCredential(8),kb)) {
            CredentialProofRetirementContract.foreignProof(a.state,b.state);
            char[] ra=CoordinatorReplayContract.login(a.state),rb=CoordinatorReplayContract.login(b.state);
            try {
                assertNotEquals(a.state.secrets().digest(ra,a.state.directBudget()),b.state.secrets().digest(ra,b.state.directBudget()),"[C24] contextual digest");
                var before=b.state.observe();assertEquals(AuthenticationOutcome.Status.DENIED_NO_WRITES,b.state.refresh(ra).status());assertEquals(before,b.state.observe());
                var pool=java.util.concurrent.Executors.newFixedThreadPool(2);var go=new java.util.concurrent.CountDownLatch(1);
                try {
                    var first=pool.submit(()->{assertTrue(go.await(5,java.util.concurrent.TimeUnit.SECONDS));return a.state.refresh(ra);});
                    var second=pool.submit(()->{assertTrue(go.await(5,java.util.concurrent.TimeUnit.SECONDS));return b.state.refresh(rb);});go.countDown();
                    var oa=first.get(8,java.util.concurrent.TimeUnit.SECONDS);var ob=second.get(8,java.util.concurrent.TimeUnit.SECONDS);
                    try(var pa=oa.credentials().orElseThrow();var pb=ob.credentials().orElseThrow()) {
                        assertEquals(30,java.time.Duration.between(a.state.clock().instant(),pa.accessExpiresAt()).getSeconds());assertEquals(45,java.time.Duration.between(b.state.clock().instant(),pb.accessExpiresAt()).getSeconds());
                        assertNotNull(a.reader.verify(pa.accessToken()));assertNotNull(b.reader.verify(pb.accessToken()));
                        assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,()->b.reader.verify(pa.accessToken())).failure());
                        var unchanged=b.state.observe();CoordinatorReplayContract.denied(a.state.refresh(ra),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);assertEquals(unchanged,b.state.observe());assertNotNull(b.reader.verify(pb.accessToken()));
                        char[] next=pb.refreshToken();try{var renew=b.state.refresh(next);assertEquals(AuthenticationOutcome.Status.AUTHORIZED,renew.status());renew.credentials().orElseThrow().close();}finally{Arrays.fill(next,'\0');}
                    }
                }finally{go.countDown();pool.shutdownNow();assertTrue(pool.awaitTermination(5,java.util.concurrent.TimeUnit.SECONDS));}
            }finally{Arrays.fill(ra,'\0');Arrays.fill(rb,'\0');}
        }finally{Arrays.fill(ka,(byte)0);Arrays.fill(kb,(byte)0);}
    }

    private static void crossContextOracle(java.util.function.Consumer<String> reader,String token) {
        assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,()->reader.accept(token),"[C24-MUTANT] cross-context authority accepted token").failure());
    }
    @Test void c28WrongConsumerReaderCompositionIsDetectedByContextOracle() {
        byte[] key=new byte[48];Arrays.fill(key,(byte)0x55);
        try(var a=new AccessV2Fixture<>(configuration("composition-A"),"yes","no",key);var b=new AccessV2Fixture<>(configuration("composition-B"),"yes","no",key);
            var pair=a.login().credentials().orElseThrow()) {
            a.assertIndependentMac(pair.accessToken());b.assertIndependentMac(pair.accessToken());
            crossContextOracle(t->b.reader.verify(t),pair.accessToken());
            var reached=new java.util.concurrent.atomic.AtomicInteger();
            var failure=assertThrows(AssertionError.class,()->crossContextOracle(t->{reached.incrementAndGet();a.reader.verify(t);},pair.accessToken()));
            assertEquals(1,reached.get());assertTrue(failure.getMessage().contains("[C24-MUTANT]"));
            System.out.println("MUTANT_REACHED_DETECTED CROSS_CONTEXT_COMPOSITION [C24-MUTANT]");
        }finally{Arrays.fill(key,(byte)0);}
    }

}
