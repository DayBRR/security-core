package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.auth.transaction.SessionId;
import java.time.Instant;
/** Immutable keyset position. Exact ascending Instant then ASCII SessionId order, never locale order. */
public record SessionCatalogPosition(Instant startedAt, SessionId sessionId)
        implements Comparable<SessionCatalogPosition> {
    public SessionCatalogPosition {
        if (startedAt == null || sessionId == null) throw LifecycleChecks.invalid();
    }
    @Override public int compareTo(SessionCatalogPosition other) {
        int time = startedAt.compareTo(other.startedAt);
        return time != 0 ? time : sessionId.value().compareTo(other.sessionId.value());
    }
    @Override public String toString() { return "SessionCatalogPosition[REDACTED]"; }
}
