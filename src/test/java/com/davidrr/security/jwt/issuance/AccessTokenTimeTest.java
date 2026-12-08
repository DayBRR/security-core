package com.davidrr.security.jwt.issuance;

import com.davidrr.security.auth.transaction.*;
import org.junit.jupiter.api.Test;
import java.time.*;
import static org.junit.jupiter.api.Assertions.*;

class AccessTokenTimeTest {
    @Test void B21_randomCannotHideExhaustedSharedBudget() {
        try(var f=new IssuerTransactionFixture()) {
            var budget=f.raw.budget(); var p=f.authenticate();
            var issuer=new StrictAccessTokenIssuer(f.policy,f.accounts,f.credentials,f.store,f.keys,f.clock,new java.security.SecureRandom() {
                public void nextBytes(byte[] bytes) { budget.elapse(Duration.ofSeconds(11)); }
            });
            assertEquals(AuthTransitionFailure.BUDGET_EXHAUSTED,assertThrows(AuthTransitionException.class,() -> f.committed(budget,tx -> issuer.prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
            assertEquals(0,f.raw.counts().returned());
        }
    }
    @Test void B19_exactMaximumExpAndMaximumConfiguredTtlAreNotSaturated() {
        try(var f=new IssuerTransactionFixture()) {
            f.clock.now=Instant.ofEpochSecond(253402300799L-37);
            var token=f.login(); assertEquals(253402300799L,token.expiresAt().getEpochSecond()); assertNotNull(f.crypto().verify(token.compactToken()));
        }
        try(var f=new IssuerTransactionFixture()) {
            var v=f.policy.verification(); var max=Duration.ofSeconds(253402300799L);
            f.policy=new AccessTokenIssuePolicy(new com.davidrr.security.jwt.authoritative.JwtVerificationPolicy(v.securityContextId(),v.issuer(),v.audiences(),v.algorithms(),v.clockSkew(),max,v.readLimits()),f.policy.audience(),f.policy.acceptedNamespaces(),f.policy.acceptedRevisionSchemes(),max);
            f.clock.now=Instant.EPOCH; assertEquals(253402300799L,f.login().expiresAt().getEpochSecond());
        }
    }
    @Test void B20_B21_afterMacExpiryRegressionAndExhaustionAreNotMissed() {
        for(int mode=0;mode<3;mode++) try(var f=new IssuerTransactionFixture()) {
            int selected=mode; var budget=f.raw.budget(); var p=f.authenticate();
            AccessSigningKeySourceContractTest.withMac(() -> {},() -> {
                if(selected==2) budget.elapse(Duration.ofSeconds(11));
                else f.clock.now=f.clock.now.plusSeconds(selected==0?37:-1);
            },() -> {
                if(selected==2) assertEquals(AuthTransitionFailure.BUDGET_EXHAUSTED,assertThrows(AuthTransitionException.class,() -> f.committed(budget,tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
                else assertEquals(selected==0?AccessTokenIssueFailure.TOKEN_EXPIRED:AccessTokenIssueFailure.INVALID_TIME,assertThrows(AccessTokenIssueException.class,() -> f.committed(budget,tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
                assertEquals(0,f.raw.counts().returned()); assertEquals(0,f.raw.counts().publications());
            });
        }
    }
    @Test void B21_budgetExpiresBeforeAndAfterEachAuthorityPort() {
        for(String stage:java.util.List.of("before:requireCurrent","after:requireCurrent","before:identity","after:identity",
                "before:requireActive","after:requireActive","before:inspect","after:inspect")) {
            try(var f=new IssuerTransactionFixture()) {
                boolean refresh=stage.contains("Active")||stage.contains("inspect");
                var digest=f.seed(1); var proof=f.authenticate(); var budget=f.raw.budget();
                var remaining=budget.remaining();
                f.portHook=s -> { if(s.equals(stage)) budget.elapse(Duration.ofSeconds(11)); };
                assertEquals(AuthTransitionFailure.BUDGET_EXHAUSTED,assertThrows(AuthTransitionException.class,() -> f.committed(budget,tx -> {
                    var l=f.accounts.acquire(tx,f.alice()); return refresh?f.issuer().prepareRefresh(tx,l,digest):f.issuer().prepareLogin(tx,l,proof);
                })).failure());
                assertTrue(remaining.compareTo(Duration.ZERO)>0); assertEquals(0,f.selections.get()); assertEquals(0,f.raw.counts().publications());
            }
        }
    }
    @Test void B18_iatTruncatesAndNeverExtendsLifetime() {
        try(var f=new IssuerTransactionFixture()) {
            f.clock.now=f.clock.now.plusNanos(999999999); var now=f.clock.now; var t=f.login();
            assertEquals(0,t.issuedAt().getNano()); assertEquals(now.getEpochSecond(),t.issuedAt().getEpochSecond());
            assertEquals(t.issuedAt().plus(f.policy.accessTtl()),t.expiresAt()); assertTrue(t.expiresAt().isBefore(now.plus(f.policy.accessTtl())));
        }
    }
    @Test void B19_epochAndUpperRangeHaveExactFailure() {
        for(Instant instant:java.util.List.of(Instant.ofEpochSecond(-1),Instant.ofEpochSecond(253402300799L),Instant.MAX)) {
            try(var f=new IssuerTransactionFixture()) {
                f.clock.now=instant;
                assertEquals(AccessTokenIssueFailure.INVALID_TIME,assertThrows(AccessTokenIssueException.class,f::login).failure()); assertEquals(0,f.selections.get());
            }
        }
        try(var f=new IssuerTransactionFixture()) { f.clock.now=Instant.EPOCH; assertEquals(Instant.EPOCH,f.login().issuedAt()); }
    }
    @Test void B20_clockExpiryAndRegressionDuringKeySelectionFailWithoutRetry() {
        for(long seconds:new long[]{-1,37,38}) try(var f=new IssuerTransactionFixture()) {
            f.selectionHook=() -> f.clock.now=f.clock.now.plusSeconds(seconds);
            assertEquals(seconds<0?AccessTokenIssueFailure.INVALID_TIME:AccessTokenIssueFailure.TOKEN_EXPIRED,assertThrows(AccessTokenIssueException.class,f::login).failure());
            assertEquals(1,f.selections.get()); assertEquals(0,f.raw.counts().returned());
        }
    }
    @Test void B15_refreshExpiryAndProofExpiryAreSeparateFromBudget() {
        try(var f=new IssuerTransactionFixture()) {
            var d=f.seed(1); f.selectionHook=() -> f.clock.now=f.clock.now.plusSeconds(60);
            assertThrows(AuthStateRejectedException.class,() -> f.refresh(d)); assertEquals(1,f.selections.get());
        }
        try(var f=new IssuerTransactionFixture()) {
            var p=f.authenticate(); f.selectionHook=() -> f.raw.expire(p);
            assertThrows(AuthStateRejectedException.class,() -> f.committed(tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p)));
        }
    }
    @Test void B21_sameBudgetExhaustionDuringSelectionPreventsResult() {
        try(var f=new IssuerTransactionFixture()) {
            var budget=f.raw.budget(); var p=f.authenticate();
            f.keys=b -> { assertSame(budget,b); budget.elapse(Duration.ofSeconds(11)); return f.material; };
            assertEquals(AuthTransitionFailure.BUDGET_EXHAUSTED,assertThrows(AuthTransitionException.class,() -> f.committed(budget,tx -> f.issuer().prepareLogin(tx,f.accounts.acquire(tx,f.alice()),p))).failure());
            assertEquals(0,f.raw.counts().returned()); assertEquals(0,f.raw.counts().publications());
        }
    }
}
