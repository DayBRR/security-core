package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.jwt.authoritative.*;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessV1RoundTripTest {
    @Test void B01_B08_unicodeUuidAndEscapesPreservedAcrossIssuerReaderAndGate() {
        for(String subject:List.of("550e8400-e29b-41d4-a716-446655440000","é😀\"\\identity","😀".repeat(256)))
            try(var f=new IssuerTransactionFixture()) {
                f.subjectAlice=subject; var token=f.login();
                assertEquals(subject,f.verifier().verify(token.compactToken()).snapshot().identity().subjectId());
                assertEquals(subject,f.crypto().verify(token.compactToken()).claims().get("sub"));
                assertEquals(f.policy.verification().issuer(),f.crypto().verify(token.compactToken()).claims().get("iss"));
            }
    }
    @Test void B17_exactFractionalSkewAndNbfUseDurationRatherThanRoundedJjwtSkew() {
        for(Duration skew:List.of(Duration.ZERO,Duration.ofMillis(500),Duration.ofSeconds(60))) try(var f=new IssuerTransactionFixture()) {
            var token=f.login(); String h=IssuerTransactionFixture.segment(token,0),b=IssuerTransactionFixture.segment(token,1);
            var v=f.policy.verification();
            var p=new JwtVerificationPolicy(v.securityContextId(),v.issuer(),v.audiences(),v.algorithms(),skew,Duration.ofSeconds(120),v.readLimits());
            // Choose wall time so now + exact skew is an integer NumericDate.
            long boundary=token.issuedAt().getEpochSecond();
            f.clock.now=token.issuedAt().minus(skew);
            var reader=new JwtCryptographicVerifier(p,(id,alg) -> f.material.key(),f.clock);
            assertNotNull(reader.verify(f.sign(h,b)));
            assertNotNull(reader.verify(f.sign(h,b.replace("}",",\"nbf\":"+boundary+"}"))));
            f.clock.now=f.clock.now.minusNanos(1);
            assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,() -> reader.verify(f.sign(h,b))).failure());
        }
    }
    @Test void B01_K01_twoConsumersBothEntrypointsAndRevisionSchemes() {
        try(var a=new IssuerTransactionFixture("context-a","tenant:a","counter-v1",Optional.of("key:a"),19);
            var b=new IssuerTransactionFixture("context-b","tenant:b","generation-v1",Optional.empty(),53)) {
            for(var f:List.of(a,b)) for(var t:List.of(f.login(),f.refresh(f.seed(1)))) {
                var s=f.verifier().verify(t.compactToken()).snapshot();
                assertEquals(f.alice(),s.identity()); assertEquals(f.scheme,s.revision().scheme());
                assertEquals(f.observe().accounts().get(f.alice()).revision(),s.revision());
                assertEquals(f.policy.accessTtl(),Duration.between(t.issuedAt(),t.expiresAt()));
                var claims=f.crypto().verify(t.compactToken()).claims();
                assertEquals(Set.of("iss","aud","sub","identity_namespace","security_revision_scheme","security_revision","token_use","iat","exp","jti"),claims.keySet());
                assertEquals(43,((String)claims.get("jti")).length());
                assertEquals(f.kid.isPresent(),IssuerTransactionFixture.segment(t,0).contains("kid"));
            }
        }
    }
    @Test void B02_originalSegmentsAndIndependentHmac() {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); String h=IssuerTransactionFixture.segment(t,0),b=IssuerTransactionFixture.segment(t,1);
            assertEquals(t.compactToken(),f.sign(h,b));
            // Only whitespace outside string values: issuer and subjects themselves contain ':'.
            String spacedHeader=" \n"+h.replace("\":", "\" : ").replace(",",", \t")+" \r\n";
            String spacedBody=" \n"+b.replace("\":", "\" : ").replace(",",", \t")+" \r\n";
            assertEquals(f.crypto().verify(t.compactToken()).claims(),f.crypto().verify(f.sign(spacedHeader,spacedBody)).claims());
            String[] p=t.compactToken().split("\\.");
            for(String broken:List.of(p[0]+"."+p[1]+".",p[0]+"."+p[1]+"."+p[2].substring(1),p[0]+"."+p[1]+"."+p[2]+"A",
                    p[0]+"."+IssuerTransactionFixture.b64(b.replace("access","refresh").getBytes(StandardCharsets.UTF_8))+"."+p[2],
                    IssuerTransactionFixture.b64(h.replace("HS256","HS384").getBytes(StandardCharsets.UTF_8))+"."+p[1]+"."+p[2])) invalid(f,broken);
            var original=f.ring.get(f.kid); byte[] key=new byte[48]; f.random.nextBytes(key);
            f.ring.put(f.kid,new javax.crypto.spec.SecretKeySpec(key,"HmacSHA256")); invalid(f,t.compactToken()); f.ring.put(f.kid,original);
        }
    }
    @Test void B03_B05_B06_B07_signedAdversarialHeadersAndClosedClaims() throws Exception {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); String h=IssuerTransactionFixture.segment(t,0),b=IssuerTransactionFixture.segment(t,1);
            for(String alg:List.of("HS384","HS512","RS256","none")) invalid(f,f.sign(h.replace("HS256",alg),b));
            for(String field:List.of("zip","crit","b64","jku","x5u","jwk")) invalid(f,f.sign(h.replace("}",",\""+field+"\":null}"),b));
            invalid(f,f.sign(h.replace("at+jwt","JWT"),b)); invalid(f,f.sign("{\"alg\":\"HS256\"}",b));
            var mapper=new com.fasterxml.jackson.databind.ObjectMapper();
            for(String field:f.crypto().verify(t.compactToken()).claims().keySet()) {
                var object=mapper.readTree(b).deepCopy(); ((com.fasterxml.jackson.databind.node.ObjectNode)object).remove(field);
                invalid(f,f.sign(h,mapper.writeValueAsString(object)));
                for(String value:List.of("null","[]","{}","true")) {
                    var changed=(com.fasterxml.jackson.databind.node.ObjectNode)mapper.readTree(b);
                    changed.set(field,mapper.readTree(value)); invalid(f,f.sign(h,mapper.writeValueAsString(changed)));
                }
                String raw=mapper.writeValueAsString(f.crypto().verify(t.compactToken()).claims().get(field));
                invalid(f,f.sign(h,b.substring(0,b.length()-1)+",\""+field+"\":"+raw+"}"));
            }
            for(String field:List.of("roles","permissions","username","uid","sv","sid","securityContextId","other")) invalid(f,f.sign(h,b.replace("}",",\""+field+"\":\"x\"}")));
            invalid(f,f.sign(h,b.replace("}",",\"\\u0065xp\":"+t.expiresAt().getEpochSecond()+"}")));
            invalid(f,f.sign(h.replace("}",",\"\\u0061lg\":\"HS256\"}"),b));
            invalid(f,f.sign(h,b+"{}")); invalid(f,f.sign(h,"\ufeff"+b));
            invalid(f,f.sign(h.getBytes(StandardCharsets.UTF_8),new byte[]{(byte)0xc3,0x28}));
            invalid(f,f.sign(h.getBytes(StandardCharsets.UTF_8),b.getBytes(StandardCharsets.UTF_16)));
            invalid(f,f.sign(h,b.replace("alice-sentinel","\\ud800")));
        }
    }
    @Test void B09_revisionBoundariesAndRawInvalidGenerations() {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); String h=IssuerTransactionFixture.segment(t,0),b=IssuerTransactionFixture.segment(t,1);
            String old=f.observe().accounts().get(f.alice()).revision().value();
            for(String value:List.of("00000000-0000-0000-0000-000000000001","A".repeat(42),"A".repeat(44),"A".repeat(42)+"B","A".repeat(43)+"=")) {
                String token=f.sign(h,b.replace(old,value));
                assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,() -> new StrictIdentityClaimsCodec(f.context,Set.of(f.scheme)).decode(f.crypto().verify(token))).failure());
            }
        }
    }
    @Test void B16_K02_destinationsNamespacesAndSchemesIsolatedWithSharedKey() {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); var v=f.policy.verification();
            for(var other:List.of(new JwtVerificationPolicy(v.securityContextId(),"other",v.audiences(),v.algorithms(),v.clockSkew(),v.maxTokenLifetime(),v.readLimits()),
                    new JwtVerificationPolicy(v.securityContextId(),v.issuer(),Set.of("other"),v.algorithms(),v.clockSkew(),v.maxTokenLifetime(),v.readLimits()))) {
                assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,() -> new JwtCryptographicVerifier(other,(id,alg) -> f.material.key(),f.clock).verify(t.compactToken())).failure());
            }
            assertThrows(SecurityValidationException.class,() -> new StrictIdentityClaimsCodec(f.context,Set.of("counter-v1")).decode(f.crypto().verify(t.compactToken())));
            var gate=new AccountSecurityGate((id,timeout) -> { fail("Must reject namespace before lookup"); return Optional.empty(); },new AccountSecurityPolicy(f.context,Set.of("other"),Duration.ofSeconds(1)));
            assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,() -> gate.requireForAccess(new StrictIdentityClaimsCodec(f.context,Set.of(f.scheme)).decode(f.crypto().verify(t.compactToken())))).failure());
        }
    }
    @Test void B17_B18_B19_readerTemporalLexicalAndNbfBoundaries() {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); String h=IssuerTransactionFixture.segment(t,0),b=IssuerTransactionFixture.segment(t,1);
            long now=f.clock.instant().getEpochSecond();
            assertNotNull(f.crypto().verify(f.sign(h,b.replace("}",",\"nbf\":"+(now-1)+"}"))));
            invalid(f,f.sign(h,b.replace("}",",\"nbf\":"+t.expiresAt().getEpochSecond()+"}")));
            for(String n:List.of("-0","-1","0.0","1e0","\"1\"","253402300800","9223372036854775808")) invalid(f,f.sign(h,b.replace("\"iat\":"+now,"\"iat\":"+n)));
            invalid(f,f.sign(h,b.replace("\"exp\":"+t.expiresAt().getEpochSecond(),"\"exp\":"+now)));
            invalid(f,f.sign(h,b.replace("\"iat\":"+now,"\"iat\":"+(now+1))));
        }
    }
    private static void invalid(IssuerTransactionFixture f,String token) {
        assertEquals(SecurityValidationFailure.TOKEN_INVALID,assertThrows(SecurityValidationException.class,() -> f.crypto().verify(token)).failure());
    }
}
