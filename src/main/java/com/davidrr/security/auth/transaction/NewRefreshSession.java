package com.davidrr.security.auth.transaction;

import java.time.Instant;

/** Internal trusted-coordinator input. Owner and revision come exclusively from current lease. */
public record NewRefreshSession(RefreshDigest digest, Instant createdAt, Instant expiresAt) {
    public NewRefreshSession {
        if (digest == null || createdAt == null || expiresAt == null || !createdAt.isBefore(expiresAt))
            throw new IllegalArgumentException("Invalid new refresh session");
    }
    @Override public String toString() { return "NewRefreshSession[REDACTED]"; }
}
