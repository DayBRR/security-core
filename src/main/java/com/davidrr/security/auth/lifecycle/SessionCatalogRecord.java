package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.SessionId;
import java.time.Instant;
import java.util.Optional;
/** Internal protected projection: never return this owner/context-bearing record to catalog clients.
 * Adapter derives one row per logical session from coherent lifetime/current-refresh/closure state.
 * effectiveExpiresAt=min(current refresh expiry, immutable absolute maximum); preserve first closure.
 * No token, digest, revision, marker, IP/UA or credential lineage belongs in this projection.
 */
public record SessionCatalogRecord(String securityContextId, SecurityIdentity owner, SessionId id,
        Instant startedAt, Instant absoluteExpiresAt, Instant effectiveExpiresAt,
        Optional<SessionCatalogClosure> closure) {
    public SessionCatalogRecord {
        LifecycleChecks.text(securityContextId,128);
        if (owner == null || id == null || startedAt == null || absoluteExpiresAt == null
                || effectiveExpiresAt == null || closure == null || !startedAt.isBefore(effectiveExpiresAt)
                || effectiveExpiresAt.isAfter(absoluteExpiresAt)
                || closure.filter(c -> c.closedAt().isBefore(startedAt)).isPresent())
            throw LifecycleChecks.invalid();
    }
    public SessionCatalogPosition position() { return new SessionCatalogPosition(startedAt,id); }
    public SessionCatalogState stateAt(Instant now) {
        if (now == null || now.isBefore(startedAt)
                || closure.filter(c -> c.closedAt().isAfter(now)).isPresent()) throw LifecycleChecks.invalid();
        return closure.isPresent() ? SessionCatalogState.CLOSED
                : !now.isBefore(effectiveExpiresAt) ? SessionCatalogState.EXPIRED : SessionCatalogState.ACTIVE;
    }
    @Override public String toString() { return "SessionCatalogRecord[REDACTED]"; }
}
