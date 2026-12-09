package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import java.time.Duration;
import java.util.function.LongSupplier;

/** Difference-based nanoTime budget. Samples must be less than 2^63 ns apart, as required for
 * signed nanoTime differences. Normal signed wrap is valid; backward samples poison the budget.
 * This local check does not implement adapter pool/lock/query/commit cancellation or timeouts.
 */
final class MonotonicAuthBudget implements AuthOperationBudget {
    private final LongSupplier nanos;
    private long last, remaining;
    private boolean invalid;

    MonotonicAuthBudget(Duration timeout, LongSupplier monotonicNanos) {
        if (timeout == null || timeout.isNegative() || timeout.isZero() || monotonicNanos == null)
            throw new IllegalArgumentException("Invalid authentication budget");
        try { remaining = timeout.toNanos(); }
        catch (ArithmeticException overflow) { throw new IllegalArgumentException("Invalid authentication budget"); }
        nanos = monotonicNanos;
        last = sample();
    }

    private long sample() {
        try { return nanos.getAsLong(); }
        catch (RuntimeException failure) {
            invalid = true;
            throw new AuthTransitionException(AuthTransitionFailure.DEPENDENCY_UNAVAILABLE);
        }
    }

    @Override public synchronized Duration remaining() {
        if (invalid) throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
        if (remaining == 0) throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);
        long now = sample();
        long elapsed = now - last; // intentional modular subtraction, supports normal nanoTime wrap
        if (elapsed < 0) {
            invalid = true;
            throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
        }
        last = now;
        remaining = elapsed >= remaining ? 0 : remaining - elapsed;
        if (remaining == 0) throw new AuthTransitionException(AuthTransitionFailure.BUDGET_EXHAUSTED);
        return Duration.ofNanos(remaining);
    }

    @Override public void requireRemaining() { remaining(); }
}
