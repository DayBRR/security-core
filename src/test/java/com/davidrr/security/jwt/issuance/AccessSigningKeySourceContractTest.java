package com.davidrr.security.jwt.issuance;

import org.junit.jupiter.api.Test;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.*;
import java.util.concurrent.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import javax.crypto.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessSigningKeySourceContractTest {
    @Test void B28_oneIssuerPreparesConcurrentlyUnderIndependentRealFixtureAuthorities() throws Exception {
        try(var authority=new IssuerTransactionFixture()) {
            var local=new ThreadLocal<IssuerTransactionFixture>();
            var accounts=dispatch(com.davidrr.security.auth.transaction.AccountIssueStatePort.class,local,f -> f.accounts);
            var credentials=dispatch(com.davidrr.security.auth.transaction.CredentialIssueBinding.class,local,f -> f.credentials);
            var refresh=dispatch(com.davidrr.security.auth.transaction.AtomicRefreshSessionStore.class,local,f -> f.store);
            var ready=new CyclicBarrier(3);
            var overlapping=new java.util.concurrent.atomic.AtomicInteger();
            SecureRandom random=new SecureRandom() {
                public void nextBytes(byte[] bytes) {
                    overlapping.incrementAndGet();
                    try { ready.await(5,TimeUnit.SECONDS); } catch(Exception e) { throw new AssertionError("Concurrent preparations did not overlap",e); }
                    authority.random.nextBytes(bytes);
                }
            };
            var issuer=new StrictAccessTokenIssuer(authority.policy,accounts,credentials,refresh,b -> authority.material,authority.clock,random);
            var executor=Executors.newFixedThreadPool(3);
            try {
                List<Callable<String>> work=new ArrayList<>();
                for(int i=0;i<3;i++) { boolean bob=i==1; work.add(() -> {
                    try(var f=new IssuerTransactionFixture()) {
                        local.set(f);
                        var id=bob?f.bob():f.alice();
                        var proof=f.raw.authenticate(bob?com.davidrr.security.contract.transaction.AuthTransactionFixture.BOB:com.davidrr.security.contract.transaction.AuthTransactionFixture.ALICE);
                        var token=f.committed(tx -> issuer.prepareLogin(tx,f.accounts.acquire(tx,id),proof));
                        var claims=authority.crypto().verify(token.compactToken()).claims();
                        assertEquals(id.subjectId(),claims.get("sub")); assertEquals(f.observe().accounts().get(id).revision().value(),claims.get("security_revision"));
                        return (String)claims.get("jti");
                    } finally { local.remove(); }
                }); }
                Set<String> seen=new HashSet<>();
                for(var result:executor.invokeAll(work,10,TimeUnit.SECONDS)) assertTrue(seen.add(result.get()));
                assertEquals(3,overlapping.get());
            } finally { executor.shutdownNow(); assertTrue(executor.awaitTermination(5,TimeUnit.SECONDS)); }
        }
    }
    @SuppressWarnings("unchecked")
    private static <T> T dispatch(Class<T> type,ThreadLocal<IssuerTransactionFixture> local,java.util.function.Function<IssuerTransactionFixture,T> select) {
        return (T)java.lang.reflect.Proxy.newProxyInstance(type.getClassLoader(),new Class<?>[]{type},(proxy,method,args) -> {
            try { return method.invoke(select.apply(local.get()),args); }
            catch(java.lang.reflect.InvocationTargetException failure) { throw failure.getCause(); }
        });
    }
    @Test void B03_runtimeRevalidatesMaterialEvenIfTrustedKeyObjectBreaksAfterConstruction() {
        for(boolean algorithm:List.of(true,false)) try(var f=new IssuerTransactionFixture()) {
            var broken=new java.util.concurrent.atomic.AtomicBoolean();
            SecretKey key=new SecretKey() {
                public String getAlgorithm(){return broken.get()&&algorithm?"HmacSHA512":"HmacSHA256";}
                public String getFormat(){return "RAW";}
                public byte[] getEncoded(){return broken.get()&&!algorithm?null:new byte[32];}
            };
            f.material=new SigningMaterial(f.context,Optional.empty(),key); broken.set(true);
            assertEquals(AccessTokenIssueFailure.INVALID_SIGNING_MATERIAL,assertThrows(AccessTokenIssueException.class,f::login).failure());
            assertEquals(0,f.raw.counts().returned());
        }
    }
    @Test void B26_selectionIsAtomicAcrossRotationAndEmergencyRetirementRequiresCoordination() {
        try(var f=new IssuerTransactionFixture()) {
            var selected=f.material; byte[] bytes=new byte[48]; f.random.nextBytes(bytes);
            var newKey=new SecretKeySpec(bytes,"HmacSHA256"); var nextId=Optional.of("next");
            var next=new SigningMaterial(f.context,nextId,newKey); f.ring.put(nextId,newKey);
            f.keys=b -> { f.material=next; return selected; }; // in-flight selection retains one version
            var inFlight=f.login();
            assertFalse(IssuerTransactionFixture.segment(inFlight,0).contains("kid"));
            assertNotNull(f.crypto().verify(inFlight.compactToken()));
            f.ring.remove(selected.keyId()); // emergency removal invalidates an already prepared JWT
            assertEquals(com.davidrr.security.account.SecurityValidationFailure.TOKEN_INVALID,assertThrows(com.davidrr.security.account.SecurityValidationException.class,() -> f.crypto().verify(inFlight.compactToken())).failure());
            // A second misaligned reader cannot validate a newly activated version.
            f.keys=b -> next; var newer=f.login();
            var reader=new com.davidrr.security.jwt.authoritative.JwtCryptographicVerifier(f.policy.verification(),(kid,alg) -> kid.equals(selected.keyId())?selected.key():null,f.clock);
            assertEquals(com.davidrr.security.account.SecurityValidationFailure.TOKEN_INVALID,assertThrows(com.davidrr.security.account.SecurityValidationException.class,() -> reader.verify(newer.compactToken())).failure());
            assertNotNull(f.crypto().verify(newer.compactToken()));
        }
    }
    /** JCA fault injection scoped by try/finally to this test; no production provider hook. */
    static void withMac(Runnable onInit, Runnable onFinal, Runnable body) {
        Provider[] original=Security.getProviders();
        Provider delegateProvider=Security.getProvider("SunJCE");
        Provider provider=new Provider("SEC001TestMac","1.0","Synthetic access issuer test") {
            { putService(new Provider.Service(this,"Mac","HmacSHA256",TestMac.class.getName(),List.of(),Map.of()) {
                @Override public Object newInstance(Object parameter) { return new TestMac(onInit,onFinal,delegateProvider); }
                @Override public boolean supportsParameter(Object parameter) { return true; }
            }); }
        };
        if(Security.insertProviderAt(provider,1)!=1) throw new AssertionError("Cannot select synthetic provider");
        try {
            // JCA otherwise silently falls back after engineInit fails. Keep the delegate object
            // for independent MAC calculation while making this fault observable by the caller.
            for(Provider p:original) if(p.getService("Mac","HmacSHA256")!=null) Security.removeProvider(p.getName());
            body.run();
        } finally {
            Security.removeProvider(provider.getName());
            for(int i=0;i<original.length;i++) if(Security.getProvider(original[i].getName())==null) Security.insertProviderAt(original[i],i+1);
        }
    }
    private static final class TestMac extends MacSpi {
        final Runnable initHook,finalHook;
        final Mac delegate;
        TestMac(Runnable initHook,Runnable finalHook,Provider provider) {
            this.initHook=initHook; this.finalHook=finalHook;
            try { delegate=Mac.getInstance("HmacSHA256",provider); }
            catch(GeneralSecurityException ex) { throw new AssertionError("Missing JDK provider"); }
        }
        protected int engineGetMacLength() { return 32; }
        protected void engineInit(Key key,AlgorithmParameterSpec params) throws InvalidKeyException,InvalidAlgorithmParameterException { initHook.run(); delegate.init(key,params); }
        protected void engineUpdate(byte b) { delegate.update(b); }
        protected void engineUpdate(byte[] bytes,int offset,int len) { delegate.update(bytes,offset,len); }
        protected byte[] engineDoFinal() { byte[] result=delegate.doFinal(); finalHook.run(); return result; }
        protected void engineReset() { delegate.reset(); }
    }
    @Test void B04_macInitAndFinalFailuresAreRedactedAndRollback() {
        for(boolean init:List.of(true,false)) try(var f=new IssuerTransactionFixture()) {
            Runnable fail=() -> { throw new ProviderException("provider-secret-sentinel"); };
            withMac(init?fail:() -> {},init?() -> {}:fail,() -> {
                var ex=assertThrows(AccessTokenIssueException.class,f::login);
                assertEquals(AccessTokenIssueFailure.SIGNING_FAILED,ex.failure()); assertNull(ex.getCause());
                assertFalse(ex.toString().contains("sentinel")); assertEquals(0,f.raw.counts().returned());
            });
        }
    }
    @Test void B28_randomConsumesExactly32NewBytesAndFailureNeverReturnsPrepared() {
        try(var f=new IssuerTransactionFixture()) {
            var calls=new java.util.concurrent.atomic.AtomicInteger();
            SecureRandom sequence=new SecureRandom() {
                public void nextBytes(byte[] bytes) { assertEquals(32,bytes.length); Arrays.fill(bytes,(byte)calls.incrementAndGet()); }
            };
            var issuer=new StrictAccessTokenIssuer(f.policy,f.accounts,f.credentials,f.store,f.keys,f.clock,sequence);
            List<String> jtis=new ArrayList<>();
            for(int i=1;i<=2;i++) { var p=f.authenticate();
                var t=f.committed(tx -> issuer.prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p));
                byte[] expected=new byte[32]; Arrays.fill(expected,(byte)i);
                assertEquals(IssuerTransactionFixture.b64(expected),f.crypto().verify(t.compactToken()).claims().get("jti")); jtis.add((String)f.crypto().verify(t.compactToken()).claims().get("jti"));
            }
            assertNotEquals(jtis.get(0),jtis.get(1)); assertEquals(2,calls.get());
            var failing=new StrictAccessTokenIssuer(f.policy,f.accounts,f.credentials,f.store,f.keys,f.clock,new SecureRandom() {
                public void nextBytes(byte[] bytes) { throw new ProviderException("random-secret-sentinel"); }
            });
            var p=f.authenticate();
            assertEquals(AccessTokenIssueFailure.SIGNING_FAILED,assertThrows(AccessTokenIssueException.class,() -> f.committed(tx -> failing.prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
            assertEquals(2,f.raw.counts().returned());
        }
    }
    @Test void B03_constructorRejectsInvalidAlgorithmSizeKidAndNonExportableKey() {
        for(SecretKey key:List.of(new SecretKeySpec(new byte[31],"HmacSHA256"),new SecretKeySpec(new byte[32],"HmacSHA512"),new SecretKey() {
            public String getAlgorithm(){return "HmacSHA256";} public String getFormat(){return "RAW";} public byte[] getEncoded(){return null;}
        })) assertThrows(IllegalArgumentException.class,() -> new SigningMaterial("ctx",Optional.empty(),key));
        for(String id:List.of("","../bad","x".repeat(129))) assertThrows(IllegalArgumentException.class,() -> new SigningMaterial("ctx",Optional.of(id),new SecretKeySpec(new byte[32],"HmacSHA256")));
    }
    @Test void B04_sourceFailuresArePreciselyRedactedNoRetry() {
        for(int mode=0;mode<4;mode++) try(var f=new IssuerTransactionFixture()) {
            int selected=mode; var count=new java.util.concurrent.atomic.AtomicInteger();
            f.keys=b -> { count.incrementAndGet(); return switch(selected) {
                case 0 -> null;
                case 1 -> throw new AccessTokenIssueException(AccessTokenIssueFailure.KEY_UNAVAILABLE);
                case 2 -> throw new IllegalStateException("secret-sentinel");
                default -> new SigningMaterial("other-context",Optional.empty(),f.material.key());
            }; };
            var ex=assertThrows(AccessTokenIssueException.class,f::login);
            assertEquals(mode<2?AccessTokenIssueFailure.KEY_UNAVAILABLE:AccessTokenIssueFailure.INVALID_SIGNING_MATERIAL,ex.failure());
            assertNull(ex.getCause()); assertFalse(ex.toString().contains("sentinel")); assertEquals(1,count.get()); assertEquals(0,f.raw.counts().returned());
        }
    }
    @Test void B26_K03_rotationOptionalKidAndExplicitIntegrationRestriction() {
        try(var f=new IssuerTransactionFixture()) {
            var old=f.login(); assertNotNull(f.verifier().verify(old.compactToken()));
            byte[] bytes=new byte[64]; f.random.nextBytes(bytes); var next=new SecretKeySpec(bytes,"HmacSHA256");
            var kid=Optional.of("version-2"); f.ring.put(kid,next); // install before activating
            f.material=new SigningMaterial(f.context,kid,next); var newer=f.login();
            assertNotNull(f.verifier().verify(old.compactToken())); assertNotNull(f.verifier().verify(newer.compactToken()));
            f.ring.remove(Optional.empty());
            assertEquals(com.davidrr.security.account.SecurityValidationFailure.TOKEN_INVALID,assertThrows(com.davidrr.security.account.SecurityValidationException.class,() -> f.crypto().verify(old.compactToken())).failure());
            assertNotNull(f.crypto().verify(newer.compactToken()));
            f.material=new SigningMaterial(f.context,Optional.empty(),next);
            f.keys=b -> { if(f.material.keyId().isEmpty()) throw new AccessTokenIssueException(AccessTokenIssueFailure.INVALID_SIGNING_MATERIAL); return f.material; };
            assertEquals(AccessTokenIssueFailure.INVALID_SIGNING_MATERIAL,assertThrows(AccessTokenIssueException.class,f::login).failure());
        }
    }
    @Test void B28_concurrentIndependentConsumersHaveNoGlobalMutableConfiguration() throws Exception {
        var executor=Executors.newFixedThreadPool(3);
        try {
            List<Callable<String>> work=new ArrayList<>();
            for(int i=0;i<9;i++) { final int id=i; work.add(() -> {
                try(var f=new IssuerTransactionFixture("context:"+id,"namespace:"+id,id%2==0?"counter-v1":"generation-v1",Optional.empty(),17+id)) {
                    var token=f.login(); assertEquals(f.alice(),f.verifier().verify(token.compactToken()).snapshot().identity());
                    return (String)f.crypto().verify(token.compactToken()).claims().get("jti");
                }
            }); }
            var results=executor.invokeAll(work,10,TimeUnit.SECONDS); Set<String> jtis=new HashSet<>();
            for(var result:results) assertTrue(jtis.add(result.get())); // finite collision detection, no entropy claim
        } finally { executor.shutdownNow(); }
    }
}
