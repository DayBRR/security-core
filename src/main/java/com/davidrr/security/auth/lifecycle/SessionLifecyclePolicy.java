package com.davidrr.security.auth.lifecycle;

import java.time.Duration;

/** Explicit limits, no implicit defaults. Semantics (local refresh-only / global revision) are fixed,
 * not switches. No receipt expiry or replay-policy override. Query projection/retention is future work.
 */
public record SessionLifecyclePolicy(String securityContextId, Duration operationTimeout,
                                     int maxQueryPageSize) {
    public SessionLifecyclePolicy {
        LifecycleChecks.text(securityContextId, 128);
        LifecycleChecks.timeout(operationTimeout);
        if (maxQueryPageSize < 1 || maxQueryPageSize > 1000) throw LifecycleChecks.invalid();
    }
    public void requireQuery(SessionCatalogQuery query) {
        if (query == null || !securityContextId.equals(query.securityContextId())
                || query.pageSize() > maxQueryPageSize) throw LifecycleChecks.invalid();
    }
    @Override public String toString() { return "SessionLifecyclePolicy[REDACTED]"; }
}
