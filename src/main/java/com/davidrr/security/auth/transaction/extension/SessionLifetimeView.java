package com.davidrr.security.auth.transaction.extension;

import com.davidrr.security.auth.transaction.RefreshOwner;
import java.time.Instant;

/** Factual immutable lifetime, not authority to write or proof of commit. The protected lookup
 * establishes provenance/ownership; a caller-constructed record does not. No secret components.
 */
public record SessionLifetimeView(RefreshOwner owner, Instant startedAt, Instant absoluteExpiresAt) {
    public SessionLifetimeView {
        if (owner == null || startedAt == null || absoluteExpiresAt == null
                || !startedAt.isBefore(absoluteExpiresAt))
            throw new IllegalArgumentException("Invalid session lifetime");
    }
    @Override public String toString() { return "SessionLifetimeView[REDACTED]"; }
}
