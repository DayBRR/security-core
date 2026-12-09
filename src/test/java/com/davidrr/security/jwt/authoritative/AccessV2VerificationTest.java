package com.davidrr.security.jwt.authoritative;

import com.davidrr.security.account.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.time.*;
import java.util.*;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.*;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;

class AccessV2VerificationTest {
    private static AccessV2VerificationPolicy policy(String context) {
        return new AccessV2VerificationPolicy(context,"test-issuer",Set.of("test-audience"),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),new JwtReadLimits(8192,1024,4096,8,256,64,1024,20));
    }
    static Stream<Arguments> invalidContexts() {
        return Stream.of(Arguments.of("null",null),Arguments.of("empty",""),Arguments.of("blank"," "),Arguments.of("leading"," ctx"),Arguments.of("trailing","ctx "),Arguments.of("NBSP","ctx\u00a0"),Arguments.of("control","ctx\n"),Arguments.of("NUL","ctx\0"),Arguments.of("high-surrogate","ctx\uD800"),Arguments.of("low-surrogate","ctx\uDC00"),Arguments.of("129-units","x".repeat(129)),Arguments.of("130-astral-units","\uD83D\uDE00".repeat(65)));
    }
    @ParameterizedTest(name="{0}") @MethodSource("invalidContexts")
    void policiesRejectInvalidContext(String label,String value) { assertThrows(IllegalArgumentException.class,()->policy(value)); }
    static Stream<Arguments> invalidClaimContexts() {
        return Stream.of(Arguments.of("null",null),Arguments.of("empty",""),Arguments.of("other-context","other"),Arguments.of("leading-space"," ctx"),Arguments.of("control","ctx\n"),Arguments.of("surrogate","ctx\uD800"),Arguments.of("too-long","x".repeat(129)),Arguments.of("number",7),Arguments.of("boolean",true),Arguments.of("array",List.of("ctx")),Arguments.of("object",Map.of("value","ctx")));
    }
    @ParameterizedTest(name="{0}") @MethodSource("invalidClaimContexts")
    void signedInvalidContextIsRejectedBeforeAccountLookup(String label,Object value) {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(31))) {
            var token=f.prepareLogin().compactToken();var claims=f.segment(token,1);claims.put("security_context_id",value);
            String changed=f.sign(f.segment(token,0),claims);f.assertIndependentMac(changed);tokenInvalid(()->f.reader.verify(changed));assertEquals(0,f.accountReads.get());
        }
    }
    @Test void markerContextAndClosedClaimSetAreMandatoryWithoutFallback() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(32))) {
            var token=f.prepareLogin().compactToken();
            for(String field:List.of("security_context_id","token_profile","iss","aud","sub","identity_namespace","security_revision_scheme","security_revision","token_use","iat","exp","jti")) {
                var claims=f.segment(token,1);claims.remove(field);String changed=f.sign(f.segment(token,0),claims);tokenInvalid(()->f.reader.verify(changed));
            }
            for(Object marker:Arrays.asList(null,"access-v1","access-v3","ACCESS-V2",2,List.of("access-v2"))) {
                var claims=f.segment(token,1);claims.put("token_profile",marker);String changed=f.sign(f.segment(token,0),claims);tokenInvalid(()->f.reader.verify(changed));
            }
            var extra=f.segment(token,1);extra.put("unexpected","value");String changed=f.sign(f.segment(token,0),extra);tokenInvalid(()->f.reader.verify(changed));assertEquals(0,f.accountReads.get());
        }
    }
    @Test void duplicateContextAndMarkerClaimsAreRejectedEvenWithValidMac() throws Exception {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(33))) {
            String token=f.prepareLogin().compactToken();var mapper=new ObjectMapper();String body=mapper.writeValueAsString(f.segment(token,1)),header=mapper.writeValueAsString(f.segment(token,0));
            for(String suffix:List.of(",\"security_context_id\":\"ctx\"}",",\"token_profile\":\"access-v2\"}",",\"security_context_id\":\"other\"}")) {
                String duplicated=f.signJson(header,body.substring(0,body.length()-1)+suffix);f.assertIndependentMac(duplicated);tokenInvalid(()->f.crypto.verify(duplicated));
            }
        }
    }
    @Test void unicodeIsExactWithoutNormalizationAndJsonEscapesRemainEquivalent() throws Exception {
        String nfc="ctx-\u00e9",nfd="ctx-e\u0301";assertNotEquals(nfc,nfd);assertNotNull(policy("\uD83D\uDE00".repeat(64)));
        try(var f=new AccessV2Fixture<>(configuration(nfc),"yes","no",syntheticKey(34))) {
            var token=f.prepareLogin().compactToken();var claims=f.segment(token,1);claims.put("security_context_id",nfd);String other=f.sign(f.segment(token,0),claims);f.assertIndependentMac(other);tokenInvalid(()->f.reader.verify(other));
            var mapper=new ObjectMapper();String body=mapper.writeValueAsString(f.segment(token,1));String escaped=body.replace(nfc,"ctx-\\u00e9");
            assertNotEquals(body,escaped);String equivalent=f.signJson(mapper.writeValueAsString(f.segment(token,0)),escaped);assertNotNull(f.reader.verify(equivalent));
        }
    }
    @Test void headersAlgorithmsKidAndSignaturesAreStrict() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(35))) {
            String token=f.prepareLogin().compactToken();
            for(String algorithm:List.of("none","HS384","RS256","hs256")) {var h=f.segment(token,0);h.put("alg",algorithm);String bad=f.sign(h,f.segment(token,1));tokenInvalid(()->f.crypto.verify(bad));}
            for(Object kid:Arrays.asList(null,"unknown","bad kid",7,List.of("synthetic-key"))) {var h=f.segment(token,0);h.put("kid",kid);String bad=f.sign(h,f.segment(token,1));tokenInvalid(()->f.crypto.verify(bad));}
            var h=f.segment(token,0);h.put("typ","JWT");String badType=f.sign(h,f.segment(token,1));tokenInvalid(()->f.crypto.verify(badType));
            h=f.segment(token,0);h.put("jku","https://invalid.example/key");String remote=f.sign(h,f.segment(token,1));tokenInvalid(()->f.crypto.verify(remote));
            String[] parts=token.split("\\.");parts[2]=(parts[2].charAt(0)=='A'?"B":"A")+parts[2].substring(1);String badMac=String.join(".",parts);tokenInvalid(()->f.crypto.verify(badMac));
            tokenInvalid(()->f.crypto.verify(token+"="));tokenInvalid(()->f.crypto.verify(" "+token));tokenInvalid(()->f.crypto.verify("x".repeat(8193)));assertEquals(0,f.accountReads.get());
        }
    }
    @Test void exactExpiryNbfMaximumLifetimeAndNumericDateLexicalRules() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(36))) {
            String token=f.prepareLogin().compactToken();var original=f.segment(token,1);long iat=((Number)original.get("iat")).longValue(),exp=((Number)original.get("exp")).longValue();
            var nbf=new LinkedHashMap<>(original);nbf.put("nbf",iat);assertNotNull(f.crypto.verify(f.sign(f.segment(token,0),nbf)));
            for(long invalid:new long[]{iat+1,exp}) {nbf.put("nbf",invalid);String t=f.sign(f.segment(token,0),nbf);tokenInvalid(()->f.crypto.verify(t));}
            for(Object invalid:List.of(-1,1.5,"1",List.of(1))) {var claims=new LinkedHashMap<>(original);claims.put("iat",invalid);String t=f.sign(f.segment(token,0),claims);tokenInvalid(()->f.crypto.verify(t));}
            var longTtl=new LinkedHashMap<>(original);longTtl.put("exp",iat+86401);String tooLong=f.sign(f.segment(token,0),longTtl);tokenInvalid(()->f.crypto.verify(tooLong));
            f.state.time(Instant.ofEpochSecond(exp).minusNanos(1));assertNotNull(f.crypto.verify(token));f.state.time(Instant.ofEpochSecond(exp));tokenInvalid(()->f.crypto.verify(token));
        }
    }
    @Test void gateRequiresCurrentRevisionAndAdmittedAccount() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(37));var pair=f.login().credentials().orElseThrow()) {
            f.state.invalidate(true,true);assertEquals(SecurityValidationFailure.REVISION_MISMATCH,assertThrows(SecurityValidationException.class,()->f.reader.verify(pair.accessToken())).failure());
            f.state.invalidate(false,true);assertEquals(SecurityValidationFailure.ACCOUNT_NOT_ADMITTED,assertThrows(SecurityValidationException.class,()->f.reader.verify(pair.accessToken())).failure());
        }
    }
    @Test void keyRotationIsExplicitAndAbsenceDoesNotProbeTheRing() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(38))) {
            String token=f.prepareLogin().compactToken();var h=f.segment(token,0);h.put("kid","new-key-id");String rotated=f.sign(h,f.segment(token,1));
            var verifier=new AccessV2CryptographicVerifier(f.verification,(kid,alg)->Set.of(Optional.of("synthetic-key"),Optional.of("new-key-id")).contains(kid)?f.key:null,f.state.clock());
            assertNotNull(verifier.verify(token));assertNotNull(verifier.verify(rotated));tokenInvalid(()->f.crypto.verify(rotated));
            h.remove("kid");String absent=f.sign(h,f.segment(token,1));tokenInvalid(()->verifier.verify(absent));
        }
    }
    @Test void expiryAfterGateAndMixedCompositionAreRejected() {
        try(var f=new AccessV2Fixture<>(configuration("ctx"),"yes","no",syntheticKey(39))) {
            String token=f.prepareLogin().compactToken();long exp=((Number)f.segment(token,1).get("exp")).longValue();
            var gate=new AccountSecurityGate((id,timeout)->{f.state.time(Instant.ofEpochSecond(exp));var a=f.state.observe().accounts().get(id);return Optional.of(new AccountSecuritySnapshot(id,AdmissionState.ADMITTED,a.revision(),"fixture",Set.of()));},new AccountSecurityPolicy("ctx",Set.of(f.config.namespace()),Duration.ofSeconds(1)));
            var reader=new AuthoritativeAccessV2TokenVerifier(f.crypto,new StrictAccessV2IdentityClaimsCodec("ctx",Set.of("counter-v1")),gate,f.state.clock());tokenInvalid(()->reader.verify(token));
            assertThrows(IllegalArgumentException.class,()->new AuthoritativeAccessV2TokenVerifier(f.crypto,new StrictAccessV2IdentityClaimsCodec("other",Set.of("counter-v1")),gate,f.state.clock()));
        }
    }
}
