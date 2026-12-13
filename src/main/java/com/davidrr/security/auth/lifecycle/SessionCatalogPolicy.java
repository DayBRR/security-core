package com.davidrr.security.auth.lifecycle;
import java.time.Duration;
/** Uses existing lifecycle bounds; cursor lifetime is explicit and never sliding. */
public record SessionCatalogPolicy(SessionLifecyclePolicy lifecycle, Duration cursorLifetime) {
    public SessionCatalogPolicy {
        if (lifecycle == null) throw LifecycleChecks.invalid();
        LifecycleChecks.timeout(cursorLifetime);
    }
    @Override public String toString() { return "SessionCatalogPolicy[REDACTED]"; }
}
