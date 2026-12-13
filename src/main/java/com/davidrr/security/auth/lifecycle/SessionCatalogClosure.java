package com.davidrr.security.auth.lifecycle;
import java.time.Instant;
/** Safe session closure facts, not a credential's terminal reason or private incident details. */
public record SessionCatalogClosure(Instant closedAt, Reason reason) {
    public enum Reason { USER_LOGOUT, ACCOUNT_LOGOUT, SECURITY }
    public SessionCatalogClosure {
        if (closedAt == null || reason == null) throw LifecycleChecks.invalid();
    }
    @Override public String toString() { return "SessionCatalogClosure[REDACTED]"; }
}
