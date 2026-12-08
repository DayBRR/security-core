package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.jwt.authoritative.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import java.time.*;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessTokenIssuePolicyTest {
    @Test void B09_validCounterExtremesAndEveryInvalidGenerationAreCheckedByIssuer() {
        for(String value:List.of("0","9223372036854775807")) try(var f=new IssuerTransactionFixture("fixture-context","fixture","counter-v1",Optional.empty(),37)) {
            f.snapshotTransform=s -> new AccountSecuritySnapshot(s.identity(),s.admission(),new SecurityRevision("counter-v1",value),s.principalName(),s.authorities());
            var token=f.login();
            assertEquals(value,new StrictIdentityClaimsCodec(f.context,Set.of("counter-v1")).decode(f.crypto().verify(token.compactToken())).revision().value());
        }
        for(String value:List.of("A".repeat(42),"A".repeat(44),"A".repeat(42)+"B","A".repeat(43)+"=","00000000-0000-0000-0000-000000000001")) try(var f=new IssuerTransactionFixture()) {
            f.snapshotTransform=s -> new AccountSecuritySnapshot(s.identity(),s.admission(),new SecurityRevision("generation-v1",value),s.principalName(),s.authorities());
            assertEquals(com.davidrr.security.auth.transaction.AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(com.davidrr.security.auth.transaction.AuthTransitionException.class,f::login).failure()); assertEquals(0,f.selections.get());
        }
    }
    @Test void K06_explicitMandatoryPolicyWithoutDefaults() {
        try(var f=new IssuerTransactionFixture()) {
            var v=f.policy.verification();
            for(Duration ttl:List.of(Duration.ZERO,Duration.ofSeconds(-1),Duration.ofMillis(1),Duration.ofSeconds(38)))
                assertThrows(IllegalArgumentException.class,() -> new AccessTokenIssuePolicy(v,f.policy.audience(),Set.of("fixture"),Set.of("counter-v1"),ttl));
            assertThrows(IllegalArgumentException.class,() -> new AccessTokenIssuePolicy(v,"other",Set.of("fixture"),Set.of("counter-v1"),Duration.ofSeconds(1)));
            for(Set<String> s:List.of(Set.<String>of(),Set.of("unknown"))) assertThrows(IllegalArgumentException.class,() -> new AccessTokenIssuePolicy(v,f.policy.audience(),Set.of("fixture"),s,Duration.ofSeconds(1)));
            assertThrows(IllegalArgumentException.class,() -> new AccessTokenIssuePolicy(null,null,null,null,null));
            assertThrows(IllegalArgumentException.class,() -> new StrictAccessTokenIssuer(null,null,null,null,null,null,null));
        }
    }
    @Test void B08_identityTextBoundariesAndImmutableSets() {
        assertNotNull(new SecurityIdentity("x".repeat(128),"😀".repeat(256)));
        for(String n:List.of("","x".repeat(129),"bad space")) assertThrows(IllegalArgumentException.class,() -> new SecurityIdentity(n,"a"));
        for(String s:List.of("","x".repeat(257)," x","x\u00a0","x\u0000","\ud800")) assertThrows(IllegalArgumentException.class,() -> new SecurityIdentity("x",s));
        try(var f=new IssuerTransactionFixture()) {
            Set<String> n=new HashSet<>(Set.of("fixture"));
            var p=new AccessTokenIssuePolicy(f.policy.verification(),f.policy.audience(),n,Set.of("counter-v1"),Duration.ofSeconds(1));
            n.clear(); assertEquals(Set.of("fixture"),p.acceptedNamespaces());
            assertThrows(UnsupportedOperationException.class,() -> p.acceptedNamespaces().clear());
        }
    }
    @ParameterizedTest @ValueSource(strings={"-1","01","+1","1.0","1e0","9223372036854775808"})
    void B09_nonCanonicalRevisionNeverSilentlyConverted(String value) {
        try(var f=new IssuerTransactionFixture("fixture-context","fixture","counter-v1",Optional.empty(),37)) {
            var base=f.accounts;
            f.accounts=new com.davidrr.security.auth.transaction.AccountIssueStatePort() {
                public com.davidrr.security.auth.transaction.AccountIssueLease acquire(com.davidrr.security.auth.transaction.AuthTransaction tx,SecurityIdentity id) { return base.acquire(tx,id); }
                public void requireActive(com.davidrr.security.auth.transaction.AuthTransaction tx,com.davidrr.security.auth.transaction.AccountIssueLease l) { base.requireActive(tx,l); }
                public AccountSecuritySnapshot requireCurrent(com.davidrr.security.auth.transaction.AuthTransaction tx,com.davidrr.security.auth.transaction.AccountIssueLease l) {
                    var s=base.requireCurrent(tx,l); return new AccountSecuritySnapshot(s.identity(),s.admission(),new SecurityRevision("counter-v1",value),s.principalName(),s.authorities());
                }
            };
            assertEquals(com.davidrr.security.auth.transaction.AuthTransitionFailure.INTEGRITY_FAILURE,assertThrows(com.davidrr.security.auth.transaction.AuthTransitionException.class,f::login).failure());
            assertEquals(0,f.selections.get());
        }
    }
    @Test void B27_eachOperationalLimitIsEnforcedAtExactBoundary() {
        try(var f=new IssuerTransactionFixture()) {
            var t=f.login(); var l=IssuerTransactionFixture.limits();
            int header=Base64.getUrlDecoder().decode(t.compactToken().split("\\.")[0]).length;
            int payload=Base64.getUrlDecoder().decode(t.compactToken().split("\\.")[1]).length;
            for(int which=0;which<8;which++) {
                int[] exact={t.compactToken().length(),header,payload,1,22,24,43,10};
                // Longest names and strings are derived from the actual flat writer output.
                String body=IssuerTransactionFixture.segment(t,1);
                try(var parser=new com.fasterxml.jackson.core.JsonFactory().createParser(body)) {
                    while(parser.nextToken()!=null) {
                        if(parser.currentToken()==com.fasterxml.jackson.core.JsonToken.FIELD_NAME) exact[5]=Math.max(exact[5],parser.currentName().length());
                        if(parser.currentToken()==com.fasterxml.jackson.core.JsonToken.VALUE_STRING) exact[6]=Math.max(exact[6],parser.getTextLength());
                    }
                } catch(java.io.IOException e) { throw new AssertionError(e); }
                for(int delta:List.of(0,-1)) {
                    int[] a=exact.clone(); a[which]+=delta;
                    if(a[which]<1) continue; // JwtReadLimits itself forbids depth zero.
                    var limits=new JwtReadLimits(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7]);
                    var v=f.policy.verification();
                    f.policy=new AccessTokenIssuePolicy(new JwtVerificationPolicy(v.securityContextId(),v.issuer(),v.audiences(),v.algorithms(),v.clockSkew(),v.maxTokenLifetime(),limits),f.policy.audience(),f.policy.acceptedNamespaces(),f.policy.acceptedRevisionSchemes(),f.policy.accessTtl());
                    if(delta==0) assertNotNull(f.login());
                    else assertEquals(AccessTokenIssueFailure.PROFILE_VIOLATION,assertThrows(AccessTokenIssueException.class,f::login).failure());
                }
            }
        }
    }
}
