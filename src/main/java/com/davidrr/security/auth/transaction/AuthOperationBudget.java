package com.davidrr.security.auth.transaction;

import java.time.Duration;

/** Shared monotonic deadline, created before authentication or owner lookup. Never reset by a port.
 * Implementations bound pool, lock, query, flush and commit work and release resources on failure.
 * Both methods throw BUDGET_EXHAUSTED when no time remains; remaining never increases.
 */
public interface AuthOperationBudget {
    Duration remaining();
    void requireRemaining();
}
