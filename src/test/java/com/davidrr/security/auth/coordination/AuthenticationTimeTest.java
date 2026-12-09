package com.davidrr.security.auth.coordination;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.SessionLifetimeView;
import org.junit.jupiter.api.Test;
import java.lang.reflect.Modifier;
import java.time.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

class AuthenticationTimeTest {
    private static final Duration SECOND = Duration.ofSeconds(1);
    private static AuthenticationPolicy policy(String context, Duration timeout, Duration ttl,
            Duration max, Duration replay, Duration margin, AuthenticationPolicy.ReplayPolicy mode) {
        return new AuthenticationPolicy(context, timeout, ttl, max, replay, margin, mode);
    }
    private static void failure(AuthTransitionFailure expected, Runnable action) {
        assertEquals(expected, assertThrows(AuthTransitionException.class, action::run).failure());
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
