package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.SessionLifetimeView;
import org.junit.jupiter.api.Test;
import java.lang.reflect.Modifier;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import com.davidrr.security.contract.coordination.*;
import static com.davidrr.security.contract.coordination.CoordinatorFixture.*;
import static com.davidrr.security.auth.coordination.TransactionalLoginTest.*;
import static org.junit.jupiter.api.Assertions.*;

class AuthenticationTimeTest {
    @Test void refreshPublicationMarginExactEqualityAndClockFailuresAfterAck() {
        for (long delta : new long[] {-1,0,1}) try(var f=wire(fixtureB())) {
            char[] original=CoordinatorReplayContract.login(f);
            Instant start=f.clock().instant();
            f.hook(p -> { if(p==Boundary.AFTER_ACK) f.time(start.plusSeconds(44).plusNanos(delta)); });
            try {
                var result=f.refresh(original);
                assertEquals(delta<0 ? AuthenticationOutcome.Status.AUTHORIZED : AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT,result.status());
                result.credentials().ifPresent(AuthorizedCredentials::close);
                assertEquals(2,f.observe().tokens().size());
            } finally { Arrays.fill(original,'\0'); }
        }
        for(boolean budget : List.of(false,true)) try(var f=wire(fixtureA())) {
            char[] original=CoordinatorReplayContract.login(f); Instant start=f.clock().instant();
            f.hook(p -> { if(p==Boundary.AFTER_ACK) { if(budget) f.exhaust(); else f.time(start.minusNanos(1)); } });
            try {
                var result=f.refresh(original); assertEquals(AuthenticationOutcome.Status.FAILED_AFTER_COMMIT,result.status());
                assertEquals(budget ? AuthenticationOutcome.Reason.BUDGET_EXHAUSTED : AuthenticationOutcome.Reason.INVALID_TIME,result.reason());
                assertTrue(result.credentials().isEmpty()); assertEquals(2,f.observe().tokens().size());
            } finally { Arrays.fill(original,'\0'); }
        }
    }
    @Test void replayConfirmedDenialSurvivesPostAckBudgetExhaustion() {
        try(var f=wire(fixtureA())) {
            char[] old=CoordinatorReplayContract.login(f);
            try {
                f.refresh(old).credentials().orElseThrow().close();
                f.hook(p -> { if(p==Boundary.AFTER_ACK) f.exhaust(); });
                CoordinatorReplayContract.denied(f.refresh(old),AuthenticationOutcome.Status.DENIED_EFFECTS_CONFIRMED);
            } finally { Arrays.fill(old,'\0'); }
        }
    }
    @Test void refreshClassifierChecksAbsoluteTimeOverflowAndReplayBoundaries() {
        var owner=new RefreshOwner(new SecurityIdentity("time","fixture"),new SessionId("time-session"));
        var revision=new com.davidrr.security.account.SecurityRevision("counter-v1","1");
        Instant start=Instant.parse("2030-01-01T00:00:00Z");
        var lifetime=new SessionLifetimeView(owner,start,start.plusSeconds(100));
        var rotated=new RefreshTokenView(owner,revision,RefreshTokenState.ROTATED,start.plusSeconds(60),Optional.of(start.plusSeconds(1)),Optional.empty(),true,false);
        assertEquals(RefreshClassifier.Kind.REPLAY,RefreshClassifier.classify(rotated,lifetime,start.plusSeconds(20),Duration.ofSeconds(20)));
        assertEquals(RefreshClassifier.Kind.REUSED,RefreshClassifier.classify(rotated,lifetime,start.plusSeconds(21),Duration.ofSeconds(20)));
        assertThrows(DateTimeException.class,()->RefreshClassifier.classify(rotated,lifetime,start,Duration.ofSeconds(20)));
        assertThrows(ArithmeticException.class,()->RefreshClassifier.classify(rotated,lifetime,start.plusSeconds(2),Duration.ofSeconds(Long.MAX_VALUE)));
        var active=new RefreshTokenView(owner,revision,RefreshTokenState.ACTIVE,start.plusSeconds(100),Optional.empty(),Optional.empty(),false,false);
        assertEquals(RefreshClassifier.Kind.EXPIRED,RefreshClassifier.classify(active,lifetime,start.plusSeconds(100),Duration.ofSeconds(20)));
    }
    private static final Duration SECOND = Duration.ofSeconds(1);
    private static AuthenticationPolicy policy(String context, Duration timeout, Duration ttl,
            Duration max, Duration replay, Duration margin, AuthenticationPolicy.ReplayPolicy mode) {
        return new AuthenticationPolicy(context, timeout, ttl, max, replay, margin, mode);
    }
    private static void failure(AuthTransitionFailure expected, Runnable action) {
        assertEquals(expected, assertThrows(AuthTransitionException.class, action::run).failure());
    }

    @Test void loginExpiryBeforeCreateBeforeCallbackEndAndAfterAckHasPreciseDestination() {
        for (Boundary point : List.of(Boundary.AFTER_SIGN, Boundary.AFTER_EVIDENCE, Boundary.AFTER_ACK))
            try (var f = fixtureA()) {
                Instant start = f.clock().instant(); f.hook(p -> { if (p == point) f.time(start.plusSeconds(30)); }); wire(f);
                denied(f.login(f.good()), point == Boundary.AFTER_ACK ? AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT : AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,
                        AuthenticationOutcome.Reason.TOKEN_EXPIRED);
                assertEquals(point == Boundary.AFTER_ACK ? 1 : 0, f.observe().tokens().size());
                assertEquals(0, f.counts().publications());
            }
    }
    @Test void loginBudgetAtEveryBoundaryIsSingleAndUnknownOnlyBeforeAck() {
        for (Boundary point : List.of(Boundary.VERIFIED, Boundary.POOL, Boundary.ACQUIRE, Boundary.AFTER_BIND,
                Boundary.AFTER_SIGN, Boundary.AFTER_CREATE, Boundary.AFTER_EVIDENCE, Boundary.BEFORE_COMMIT,
                Boundary.AFTER_DURABLE_BEFORE_ACK, Boundary.AFTER_ACK)) try (var f = fixtureA()) {
            f.hook(p -> { if (p == point) f.exhaust(); }); wire(f);
            var result = f.login(f.good());
            var status = point == Boundary.AFTER_ACK ? AuthenticationOutcome.Status.FAILED_AFTER_COMMIT
                    : point == Boundary.AFTER_DURABLE_BEFORE_ACK ? AuthenticationOutcome.Status.COMMIT_UNKNOWN : AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT;
            assertEquals(status, result.status(), point.toString()); assertTrue(result.credentials().isEmpty());
            // A UoW-origin timeout after callback need not carry the triggering category separately.
            assertEquals(status == AuthenticationOutcome.Status.COMMIT_UNKNOWN ? AuthenticationOutcome.Reason.UNEXPECTED : AuthenticationOutcome.Reason.BUDGET_EXHAUSTED, result.reason());
            assertEquals(point == Boundary.AFTER_ACK || point == Boundary.AFTER_DURABLE_BEFORE_ACK ? 1 : 0, f.observe().tokens().size());
            assertEquals(0, f.counts().publications());
        }
    }
    @Test void loginClockRegressionIsDetectedAcrossPhasesAndDoesNotReclassifyAck() {
        for (Boundary point : List.of(Boundary.VERIFIED, Boundary.AFTER_SIGN, Boundary.AFTER_EVIDENCE, Boundary.AFTER_ACK))
            try (var f = fixtureA()) {
                Instant start = f.clock().instant(); f.hook(p -> { if (p == point) f.time(start.minusNanos(1)); }); wire(f);
                denied(f.login(f.good()), point == Boundary.AFTER_ACK ? AuthenticationOutcome.Status.FAILED_AFTER_COMMIT : AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT,
                        AuthenticationOutcome.Reason.INVALID_TIME);
                assertEquals(point == Boundary.AFTER_ACK ? 1 : 0, f.observe().tokens().size());
            }
    }
    @Test void loginPublicationMarginIsStrictAtEqualityAndAllowsOneNanosecondBefore() {
        for (int delta : List.of(-1, 0, 1)) try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), p.refreshTtl(), p.sessionMaxLifetime(), p.replayWindow(), SECOND, p.replayPolicy());
            Instant start = f.clock().instant(); f.hook(point -> { if (point == Boundary.AFTER_ACK) f.time(start.plusSeconds(29).plusNanos(delta)); }); wire(f);
            var result = f.login(f.good());
            if (delta < 0) { assertEquals(AuthenticationOutcome.Status.AUTHORIZED, result.status()); result.credentials().orElseThrow().close(); }
            else denied(result, AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT, AuthenticationOutcome.Reason.TOKEN_EXPIRED);
        }
    }
    @Test void loginRefreshAndMaximumExpiryAreCheckedAfterAckWithoutTruncatingAccess() {
        for (boolean maximum : List.of(false, true)) try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), maximum ? p.refreshTtl() : SECOND,
                    maximum ? SECOND : p.sessionMaxLifetime(), p.replayWindow(), Duration.ZERO, p.replayPolicy());
            Instant start = f.clock().instant(); f.hook(point -> { if (point == Boundary.AFTER_ACK) f.time(start.plusSeconds(1)); }); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.PREPARED_EXPIRED_AFTER_COMMIT, AuthenticationOutcome.Reason.TOKEN_EXPIRED);
            assertEquals(1, f.observe().tokens().size());
        }
        try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), p.refreshTtl(), SECOND, p.replayWindow(), Duration.ZERO, p.replayPolicy()); wire(f);
            var result = f.login(f.good());
            try (var pair = result.credentials().orElseThrow()) {
                assertTrue(pair.accessExpiresAt().isAfter(f.observe().lifetimes().values().iterator().next().absoluteExpiresAt()), "Approved access residual remains explicit");
            }
        }
    }
    @Test void loginCheckedInstantAdditionsCannotHideOverflowBehindMinimum() {
        for (boolean ttl : List.of(false, true)) try (var f = fixtureA()) {
            var p = f.policy; Duration huge = Duration.ofSeconds(Long.MAX_VALUE);
            f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), ttl ? huge : p.refreshTtl(), ttl ? SECOND : huge,
                    p.replayWindow(), Duration.ZERO, p.replayPolicy()); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INVALID_TIME);
            assertTrue(f.observe().tokens().isEmpty());
        }
    }
    @Test void loginPostAckClockFailureAndThresholdOverflowRemainConfirmed() {
        try (var f = fixtureA()) {
            f.failAt(Boundary.AFTER_ACK); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_AFTER_COMMIT, AuthenticationOutcome.Reason.INVALID_TIME);
            assertEquals(1, f.counts().commits());
        }
        try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), p.refreshTtl(), p.sessionMaxLifetime(), p.replayWindow(), SECOND, p.replayPolicy());
            f.hook(point -> { if (point == Boundary.AFTER_ACK) f.time(Instant.MAX); }); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_AFTER_COMMIT, AuthenticationOutcome.Reason.INVALID_TIME);
            assertEquals(1, f.observe().tokens().size());
        }
    }
    @Test void lifetimeInitialTtlBelowEqualAndAboveMaximumUsesTheSameAggregate() {
        for (Duration ttl : List.of(Duration.ofSeconds(30), Duration.ofSeconds(120), Duration.ofSeconds(200))) try (var f = fixtureA()) {
            var p = f.policy; f.policy = new AuthenticationPolicy(p.securityContextId(), p.operationTimeout(), ttl, p.sessionMaxLifetime(), p.replayWindow(), p.publicationMargin(), p.replayPolicy());
            wire(f); SessionLifetimeContract.initialLogin(f);
        }
    }
    @Test void lifetimeInitialOverCapRequestCannotPartiallyCommit() { try (var f = fixtureA()) { SessionLifetimeContract.invalidInitialExpiry(f); } }
    @Test void loginRejectsFutureIssuedAtFromARealIssuerWithAnIncoherentClock() {
        try (var f = fixtureA()) {
            f.issuer = f.issuerAt(f.clock().instant().plusSeconds(5)); wire(f);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_BEFORE_COMMIT, AuthenticationOutcome.Reason.INVALID_TIME);
            assertTrue(f.observe().tokens().isEmpty()); assertEquals(0, f.counts().commits());
        }
    }
    @Test void loginFinalClockCannotHideBudgetExhaustionAfterAck() {
        try (var f = fixtureA()) {
            java.util.concurrent.atomic.AtomicBoolean confirmed = new java.util.concurrent.atomic.AtomicBoolean();
            Clock normal = f.clock();
            Clock costly = new Clock() {
                @Override public ZoneId getZone() { return ZoneOffset.UTC; }
                @Override public Clock withZone(ZoneId zone) { return this; }
                @Override public Instant instant() {
                    if (confirmed.get()) f.exhaust();
                    return normal.instant();
                }
            };
            f.hook(point -> { if (point == Boundary.AFTER_ACK) confirmed.set(true); });
            var engine = new DefaultTransactionalAuthentication<>(f.policy(), f.verifier(), f.units(), f.accounts(), f.binding(), f.store(),
                    f.bounded(), f.revisions(), f.issuer(), f.secrets(), f.evidence(), f.observer(), costly, f.nanos());
            f.driver(engine::login);
            denied(f.login(f.good()), AuthenticationOutcome.Status.FAILED_AFTER_COMMIT, AuthenticationOutcome.Reason.BUDGET_EXHAUSTED);
            assertEquals(1, f.counts().commits()); assertEquals(0, f.counts().publications());
        }
    }

    @Test void policyRequiresAllExplicitComponentsAndSupportsTtlEitherSideOfMaximum() {
        for (Duration ttl : List.of(Duration.ofNanos(1), SECOND, Duration.ofDays(1))) {
            var p = policy("fixture-A", SECOND, ttl, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT);
            assertEquals(ttl, p.refreshTtl()); assertEquals(SECOND, p.sessionMaxLifetime());
            assertEquals(SECOND, p.operationTimeout()); assertEquals(SECOND, p.replayWindow());
            assertEquals(Duration.ZERO, p.publicationMargin()); assertEquals("fixture-A", p.securityContextId());
            assertEquals(AuthenticationPolicy.ReplayPolicy.ACCOUNT, p.replayPolicy());
            assertEquals("AuthenticationPolicy[REDACTED]", p.toString());
        }
        for (Duration bad : Arrays.asList(null, Duration.ZERO, Duration.ofNanos(-1))) {
            assertThrows(IllegalArgumentException.class, () -> policy("x", bad, SECOND, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
            assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, bad, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
            assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, bad, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
            assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, SECOND, bad, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        }
        for (Duration bad : Arrays.asList(null, Duration.ofNanos(-1)))
            assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, SECOND, SECOND, bad, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, SECOND, SECOND, Duration.ZERO, null));
        assertEquals(1, AuthenticationPolicy.class.getConstructors().length);
    }

    @Test void policyRejectsBadContextAndArithmeticOverflowWithFixedDiagnostic() {
        for (String bad : Arrays.asList(null, "", " ", "x".repeat(129), "a\0", "a\nb", "\ud800", "\udc00", "\ud800x")) {
            var failure = assertThrows(IllegalArgumentException.class, () -> policy(bad, SECOND, SECOND, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
            assertEquals("Invalid authentication policy", failure.getMessage()); assertNull(failure.getCause());
        }
        assertDoesNotThrow(() -> policy("x".repeat(128), SECOND, SECOND, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        assertDoesNotThrow(() -> policy("x\ud83d\udd12", SECOND, SECOND, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        Duration huge = Duration.ofSeconds(Long.MAX_VALUE);
        assertThrows(IllegalArgumentException.class, () -> policy("x", huge, SECOND, SECOND, SECOND, Duration.ZERO, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, huge, SECOND, SECOND, SECOND, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, huge, SECOND, SECOND, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
        assertThrows(IllegalArgumentException.class, () -> policy("x", SECOND, SECOND, SECOND, huge, SECOND, AuthenticationPolicy.ReplayPolicy.ACCOUNT));
    }

    @Test void budgetUsesOneDecreasingDeadlineAndExpiresAtEqualityWithoutRevival() {
        AtomicLong time = new AtomicLong(-100);
        var budget = new MonotonicAuthBudget(Duration.ofNanos(10), time::get);
        assertEquals(Duration.ofNanos(10), budget.remaining());
        time.addAndGet(4); assertEquals(Duration.ofNanos(6), budget.remaining());
        budget.requireRemaining(); assertEquals(Duration.ofNanos(6), budget.remaining());
        time.addAndGet(5); assertEquals(Duration.ofNanos(1), budget.remaining());
        time.incrementAndGet(); failure(AuthTransitionFailure.BUDGET_EXHAUSTED, budget::remaining);
        time.set(-100); failure(AuthTransitionFailure.BUDGET_EXHAUSTED, budget::requireRemaining);
    }

    @Test void budgetSupportsSignedNanoTimeWrapAndLargeRepresentableTimeout() {
        AtomicLong time = new AtomicLong(Long.MAX_VALUE - 3);
        var budget = new MonotonicAuthBudget(Duration.ofNanos(10), time::get);
        time.set(Long.MIN_VALUE + 1); assertEquals(Duration.ofNanos(5), budget.remaining());
        time.addAndGet(5); failure(AuthTransitionFailure.BUDGET_EXHAUSTED, budget::remaining);
        time.set(-1); var largest = new MonotonicAuthBudget(Duration.ofNanos(Long.MAX_VALUE), time::get);
        time.set(Long.MAX_VALUE - 2); assertEquals(Duration.ofNanos(1), largest.remaining());
        time.incrementAndGet(); failure(AuthTransitionFailure.BUDGET_EXHAUSTED, largest::remaining);
    }

    @Test void budgetRejectsBackwardSamplesPermanentlyAndSanitizesSupplierFailures() {
        AtomicLong time = new AtomicLong(100);
        var budget = new MonotonicAuthBudget(SECOND, time::get);
        time.set(99); failure(AuthTransitionFailure.INTEGRITY_FAILURE, budget::remaining);
        time.set(101); failure(AuthTransitionFailure.INTEGRITY_FAILURE, budget::remaining);
        AtomicLong calls = new AtomicLong();
        var failing = new MonotonicAuthBudget(SECOND, () -> {
            if (calls.incrementAndGet() > 1) throw new IllegalStateException("synthetic private diagnostic");
            return 0L;
        });
        var ex = assertThrows(AuthTransitionException.class, failing::remaining);
        assertEquals(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE, ex.failure());
        assertNull(ex.getCause()); assertFalse(ex.toString().contains("synthetic private diagnostic"));
        failure(AuthTransitionFailure.INTEGRITY_FAILURE, failing::remaining);
    }

    @Test void budgetRejectsInvalidConstructionAndOvershoot() {
        for (Duration bad : Arrays.asList(null, Duration.ZERO, Duration.ofNanos(-1), Duration.ofSeconds(Long.MAX_VALUE)))
            assertThrows(IllegalArgumentException.class, () -> new MonotonicAuthBudget(bad, () -> 0L));
        assertThrows(IllegalArgumentException.class, () -> new MonotonicAuthBudget(SECOND, null));
        AtomicLong time = new AtomicLong(); var b = new MonotonicAuthBudget(Duration.ofNanos(1), time::get);
        time.set(Long.MAX_VALUE); failure(AuthTransitionFailure.BUDGET_EXHAUSTED, b::requireRemaining);
        assertFalse(Modifier.isPublic(MonotonicAuthBudget.class.getModifiers()));
    }

    @Test void lifetimeViewRejectsMissingOwnerAndNonpositiveIntervalWithoutDisclosingOwner() {
        var owner = new RefreshOwner(new SecurityIdentity("fixture", "alice"), new SessionId("synthetic-session"));
        Instant start = Instant.parse("2030-01-01T00:00:00Z");
        var view = new SessionLifetimeView(owner, start, start.plusNanos(1));
        assertEquals(owner, view.owner()); assertEquals(start, view.startedAt());
        assertEquals(start.plusNanos(1), view.absoluteExpiresAt());
        assertEquals("SessionLifetimeView[REDACTED]", view.toString());
        assertThrows(IllegalArgumentException.class, () -> new SessionLifetimeView(null, start, start.plusSeconds(1)));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifetimeView(owner, null, start));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifetimeView(owner, start, null));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifetimeView(owner, start, start));
        assertThrows(IllegalArgumentException.class, () -> new SessionLifetimeView(owner, start, start.minusNanos(1)));
    }
}
