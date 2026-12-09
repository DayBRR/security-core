package com.davidrr.security.jwt.issuance;

import com.davidrr.security.account.*;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.contract.jwt.AccessV2Fixture;
import com.davidrr.security.contract.coordination.ReferenceCoordinatorFixture.Configuration;
import java.time.*;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static com.davidrr.security.contract.jwt.AccessV2Fixture.*;

class AccessV2IssuanceTest {
    @Test void genuineLoginSignsTwelveClosedClaimsWithBothRevisionSchemesAndOptionalKid() {
        for(String scheme:List.of("counter-v1","generation-v1")) {
            var c=configuration("Unicode-context-\u00e9-\uD83D\uDE00");
            var cfg=new Configuration(c.context(),c.namespace(),c.subject(),scheme,scheme.equals("counter-v1")?c.kid():Optional.empty(),c.timeout(),c.refreshTtl(),c.maximum(),c.replayWindow(),c.margin(),c.accessTtl(),c.issuer(),c.audience());
            try(var f=new AccessV2Fixture<>(cfg,"yes","no",syntheticKey(22));var pair=f.login().credentials().orElseThrow()) {
                String token=pair.accessToken();f.assertIndependentMac(token);var values=f.crypto.verify(token).claims();
                assertEquals(Set.of("iss","aud","sub","identity_namespace","security_revision_scheme","security_revision","token_use","iat","exp","jti","security_context_id","token_profile"),values.keySet());
                assertEquals(cfg.context(),values.get("security_context_id"));assertEquals("access-v2",values.get("token_profile"));assertEquals("access",values.get("token_use"));
                assertEquals(cfg.issuer(),values.get("iss"));assertEquals(cfg.audience(),values.get("aud"));assertEquals(cfg.subject(),values.get("sub"));assertEquals(cfg.namespace(),values.get("identity_namespace"));
                assertEquals(scheme,values.get("security_revision_scheme"));assertEquals(30L,(Long)values.get("exp")-(Long)values.get("iat"));
                var header=f.segment(token,0);assertEquals("HS256",header.get("alg"));assertEquals("at+jwt",header.get("typ"));assertEquals(cfg.kid().isPresent(),header.containsKey("kid"));assertEquals(cfg.kid().isPresent()?Set.of("alg","typ","kid"):Set.of("alg","typ"),header.keySet());
                assertEquals(f.state.identity(),f.reader.verify(token).snapshot().identity());
                var retired=assertThrows(AuthTransitionException.class,()->f.state.binding().identity(f.state.capturedProof()));assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,retired.failure());
            }
        }
    }
    @Test void refreshPreparationRequiresActiveTokenAndDoesNotConsumeOrPublish() {
        try(var f=new AccessV2Fixture<>(configuration("active-only"),"yes","no",syntheticKey(23))) {
            char[] refresh;try(var pair=f.login().credentials().orElseThrow()){refresh=pair.refreshToken();}
            try {
                var digest=f.state.secrets().digest(refresh,f.state.directBudget());var before=f.state.observe();
                var prepared=f.state.units().committed(f.state.directBudget(),t->f.issuer.prepareRefresh(t,f.state.accounts().acquire(t,f.state.identity()),digest));
                assertNotNull(f.crypto.verify(prepared.compactToken()));assertEquals(before,f.state.observe());assertEquals(0,f.state.counts().publications());
                f.state.refresh(refresh).credentials().orElseThrow().close();
                assertThrows(AuthStateRejectedException.class,()->f.state.units().committed(f.state.directBudget(),t->f.issuer.prepareRefresh(t,f.state.accounts().acquire(t,f.state.identity()),digest)));
            }finally{Arrays.fill(refresh,'\0');}
        }
    }
    @Test void fakeStaleAndRetiredProofsCannotIssue() {
        try(var f=new AccessV2Fixture<>(configuration("proof-owner"),"yes","no",syntheticKey(24))) {
            f.state.units().committed(f.state.directBudget(),t->{var l=f.state.accounts().acquire(t,f.state.identity());
                assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,()->f.issuer.prepareLogin(t,l,new CredentialIssueProof(){})).failure());return null;});
            var attempt=f.state.verifier().verify(f.state.good(),f.state.directBudget());var proof=attempt.proof();f.state.invalidate(true,true);
            try{assertThrows(AuthStateRejectedException.class,()->f.state.units().committed(f.state.directBudget(),t->f.issuer.prepareLogin(t,f.state.accounts().acquire(t,f.state.identity()),proof)));}finally{attempt.close();}
            assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,()->f.state.binding().identity(proof)).failure());
        }
    }
    @Test void wrongSigningContextAndRetirementDuringPreparationAbortBeforeWrites() {
        for(boolean retire:List.of(false,true))try(var f=new AccessV2Fixture<>(configuration("key-context"),"yes","no",syntheticKey(25))) {
            var issuer=new StrictAccessV2TokenIssuer(f.issue,f.state.accounts(),f.state.binding(),f.state.store(),budget->{if(retire)f.state.capturedAttempt().close();return new SigningMaterial(retire?f.config.context():"foreign-context",f.config.kid(),f.key);},f.state.clock(),new java.security.SecureRandom());
            var attempt=f.state.verifier().verify(f.state.good(),f.state.directBudget());var proof=attempt.proof();var before=f.state.observe();
            try{if(retire)assertEquals(AuthTransitionFailure.INVALID_CAPABILITY,assertThrows(AuthTransitionException.class,()->f.state.units().committed(f.state.directBudget(),t->issuer.prepareLogin(t,f.state.accounts().acquire(t,f.state.identity()),proof))).failure());
                else assertEquals(AccessTokenIssueFailure.INVALID_SIGNING_MATERIAL,assertThrows(AccessTokenIssueException.class,()->f.state.units().committed(f.state.directBudget(),t->issuer.prepareLogin(t,f.state.accounts().acquire(t,f.state.identity()),proof))).failure());
                assertEquals(before,f.state.observe());
            }finally{attempt.close();}
        }
    }
    @Test void emissionPolicyRejectsUnrepresentableProfileLimitsAndInvalidTtl() {
        try(var f=new AccessV2Fixture<>(configuration("limits"),"yes","no",syntheticKey(26))) {
            assertThrows(IllegalArgumentException.class,()->new AccessV2TokenIssuePolicy(f.verification,f.config.audience(),Set.of(f.config.namespace()),Set.of(f.config.scheme()),Duration.ofMillis(1)));
            var small=new com.davidrr.security.jwt.authoritative.AccessV2VerificationPolicy(f.config.context(),f.config.issuer(),Set.of(f.config.audience()),Set.of("HS256"),Duration.ZERO,Duration.ofDays(1),new com.davidrr.security.jwt.authoritative.JwtReadLimits(8192,1024,4096,8,25,64,1024,20));
            assertThrows(IllegalArgumentException.class,()->new AccessV2TokenIssuePolicy(small,f.config.audience(),Set.of(f.config.namespace()),Set.of(f.config.scheme()),Duration.ofSeconds(30)));
        }
    }
}
