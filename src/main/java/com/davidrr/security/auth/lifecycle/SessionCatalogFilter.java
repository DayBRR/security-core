package com.davidrr.security.auth.lifecycle;
import java.util.Set;
/** Explicit nonempty selection; immutable and authenticated into every cursor. */
public record SessionCatalogFilter(Set<SessionCatalogState> states) {
    public SessionCatalogFilter {
        if (states == null || states.isEmpty()) throw LifecycleChecks.invalid();
        states = Set.copyOf(states);
    }
    @Override public String toString() { return "SessionCatalogFilter[REDACTED]"; }
}
