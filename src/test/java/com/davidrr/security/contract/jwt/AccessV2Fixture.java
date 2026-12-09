package com.davidrr.security.contract.jwt;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.coordination.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.coordination.ReferenceCoordinatorFixture;
import com.davidrr.security.jwt.authoritative.*;
import com.davidrr.security.jwt.issuance.*;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.*;
import static org.junit.jupiter.api.Assertions.*;

/** Synthetic source-only composition over the committed III fixture, independent of partial IV.
 * Cryptographic issuer, parser, MAC, codec and gate are real. No storage/multinode certification.
 */
public final class AccessV2Fixture<C> implements AutoCloseable {
    public final ReferenceCoordinatorFixture<C> state;
    public final ReferenceCoordinatorFixture.Configuration config;
    public final AccessV2VerificationPolicy verification;
    public final AccessV2TokenIssuePolicy issue;
    public final SecretKeySpec key;
    public final StrictAccessV2TokenIssuer issuer;
    public final AccessV2CryptographicVerifier crypto;
    public final AuthoritativeAccessV2TokenVerifier reader;
    public final AtomicInteger accountReads=new AtomicInteger();
    private final ObjectMapper json=new ObjectMapper();
    public static ReferenceCoordinatorFixture.Configuration configuration(String context) {
        return new ReferenceCoordinatorFixture.Configuration(context,"test-namespace","test-subject","counter-v1",
                Optional.of("synthetic-key"),Duration.ofSeconds(10),Duration.ofSeconds(60),Duration.ofSeconds(120),
                Duration.ofSeconds(20),Duration.ZERO,Duration.ofSeconds(30),"test-issuer","test-audience");
    }
    public static byte[] syntheticKey(int marker) { byte[] bytes=new byte[48]; Arrays.fill(bytes,(byte)marker); return bytes; }
    public AccessV2Fixture(ReferenceCoordinatorFixture.Configuration configuration,C good,C bad,byte[] syntheticKey) {
        config=configuration; state=new ReferenceCoordinatorFixture<>(config,good,bad);
        key=new SecretKeySpec(syntheticKey,"HmacSHA256");
        verification=new AccessV2VerificationPolicy(config.context(),config.issuer(),Set.of(config.audience()),Set.of("HS256"),
                Duration.ZERO,Duration.ofDays(1),new JwtReadLimits(8192,1024,4096,8,256,64,1024,20));
        issue=new AccessV2TokenIssuePolicy(verification,config.audience(),Set.of(config.namespace()),Set.of(config.scheme()),config.accessTtl());
        issuer=new StrictAccessV2TokenIssuer(issue,state.accounts(),state.binding(),state.store(),
                b->new SigningMaterial(config.context(),config.kid(),key),state.clock(),new Samples(config.context().hashCode()));
        state.secrets=new SecureRandomRefreshSecrets(config.context(),new Samples(config.context().hashCode()));
        crypto=new AccessV2CryptographicVerifier(verification,(kid,alg)->config.kid().equals(kid)?key:null,state.clock());
        reader=new AuthoritativeAccessV2TokenVerifier(crypto,new StrictAccessV2IdentityClaimsCodec(config.context(),Set.of(config.scheme())),
                new AccountSecurityGate((id,timeout)->{
                    accountReads.incrementAndGet();
                    return Optional.ofNullable(state.observe().accounts().get(id)).map(a->new AccountSecuritySnapshot(id,
                            a.admitted()?AdmissionState.ADMITTED:AdmissionState.NOT_ADMITTED,a.revision(),"synthetic-principal",Set.of("scope:fixture")));
                },new AccountSecurityPolicy(config.context(),Set.of(config.namespace()),Duration.ofSeconds(1))),state.clock());
        useV2();
    }
    public void useV2() { state.issuer=issuer; wire(state.units()); }
    public void wire(AuthUnitOfWork units) {
        var engine=new DefaultTransactionalAuthentication<C>(state.policy(),state.verifier(),units,state.accounts(),state.binding(),
                state.store(),state.bounded(),state.revisions(),state.issuer(),state.secrets(),state.evidence(),state.observer(),state.clock(),state.nanos());
        state.driver(engine::login); state.refreshDriver(engine::refresh);
    }
    public AuthenticationOutcome login() { return state.login(state.good()); }
    public PreparedAccessToken prepareLogin() {
        var attempt=state.verifier().verify(state.good(),state.directBudget());
        try { var proof=attempt.proof(); return state.units().committed(state.directBudget(),t->issuer.prepareLogin(t,state.accounts().acquire(t,state.identity()),proof)); }
        finally { attempt.close(); }
    }
    public void useV1() {
        var old=new AccessTokenIssuePolicy(v1Policy(),config.audience(),Set.of(config.namespace()),Set.of(config.scheme()),config.accessTtl());
        state.issuer=new StrictAccessTokenIssuer(old,state.accounts(),state.binding(),state.store(),b->new SigningMaterial(config.context(),config.kid(),key),state.clock(),new Samples(config.context().hashCode()));
        wire(state.units());
    }
    public JwtVerificationPolicy v1Policy() { return new JwtVerificationPolicy(config.context(),config.issuer(),Set.of(config.audience()),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),verification.readLimits()); }
    public Map<String,Object> segment(String token,int index) {
        try { return json.readValue(Base64.getUrlDecoder().decode(token.split("\\.")[index]),new TypeReference<LinkedHashMap<String,Object>>(){}); }
        catch(Exception failure) { throw new AssertionError("Synthetic JSON parsing failed"); }
    }
    public String sign(Map<String,Object> header,Map<String,Object> claims) {
        try { return signJson(json.writeValueAsString(header),json.writeValueAsString(claims)); }
        catch(Exception failure) { throw new AssertionError("Synthetic JSON encoding failed"); }
    }
    /** Adversarial fixtures only; positive outcomes always come from the real coordinator/issuer. */
    public String signJson(String header,String claims) {
        try {
            var encoder=Base64.getUrlEncoder().withoutPadding();
            String input=encoder.encodeToString(header.getBytes(StandardCharsets.UTF_8))+"."+encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8));
            Mac mac=Mac.getInstance("HmacSHA256");mac.init(key);byte[] signature=mac.doFinal(input.getBytes(StandardCharsets.US_ASCII));
            try{return input+"."+encoder.encodeToString(signature);}finally{Arrays.fill(signature,(byte)0);}
        }catch(GeneralSecurityException failure){throw new AssertionError("Synthetic signing failed");}
    }
    public void assertIndependentMac(String token) {
        try {
            String[] parts=token.split("\\.");Mac mac=Mac.getInstance("HmacSHA256");mac.init(key);
            byte[] calculated=mac.doFinal((parts[0]+"."+parts[1]).getBytes(StandardCharsets.US_ASCII)),presented=Base64.getUrlDecoder().decode(parts[2]);
            try{assertTrue(MessageDigest.isEqual(calculated,presented),"[V2-MAC] independent original-segment MAC");}
            finally{Arrays.fill(calculated,(byte)0);Arrays.fill(presented,(byte)0);}
        }catch(GeneralSecurityException failure){throw new AssertionError("Independent MAC infrastructure failed");}
    }
    public static void tokenInvalid(Runnable work) {
        assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,work::run).failure());
    }
    private static final class Samples extends SecureRandom {
        private final AtomicLong sequence;
        Samples(long seed) {sequence=new AtomicLong(seed);}
        @Override public void nextBytes(byte[] bytes) {long n=sequence.incrementAndGet();for(int k=0;k<bytes.length;k++)bytes[k]=(byte)(n>>>((k%8)*8));}
    }
    @Override public void close() {state.close();}
}
