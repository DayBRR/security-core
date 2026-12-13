package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.auth.transaction.SessionId;
import java.time.Instant;
import java.util.Optional;
/** Public allowlist projection. currentSession is set only by genuine issuer linkage. */
public record SessionCatalogEntry(SessionId id, Instant startedAt, Instant absoluteExpiresAt,
        Instant effectiveExpiresAt, SessionCatalogState state, Optional<SessionCatalogClosure> closure,
        boolean currentSession) {
    public SessionCatalogEntry {
        if (id == null || startedAt == null || absoluteExpiresAt == null || effectiveExpiresAt == null
                || state == null || closure == null || !startedAt.isBefore(effectiveExpiresAt)
                || effectiveExpiresAt.isAfter(absoluteExpiresAt)
                || (state == SessionCatalogState.CLOSED) != closure.isPresent()
                || closure.filter(c -> c.closedAt().isBefore(startedAt)).isPresent())
            throw LifecycleChecks.invalid();
    }
    @Override public String toString() { return "SessionCatalogEntry[REDACTED]"; }
}
