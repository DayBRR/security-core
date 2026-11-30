package com.davidrr.security.auth.transaction;

import com.davidrr.security.account.SecurityIdentity;

/** Lookup hint only; ownership must be reread under the account lease. Not a transport DTO. */
public record RefreshOwner(SecurityIdentity identity, SessionId sessionId) {
    public RefreshOwner {
        if (identity == null || sessionId == null) throw new IllegalArgumentException("Invalid refresh owner");
    }
    @Override public String toString() { return "RefreshOwner[REDACTED]"; }
}
