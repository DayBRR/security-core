package com.davidrr.security.auth.lifecycle;
import com.davidrr.security.auth.transaction.*;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
/** Trusted bounded read SPI, not an authorization source.
 * Validate genuine tx/lease/resource/context/owner/thread/lifecycle, then budget/fence before I/O.
 * Shares effective account ordering and backing domain with login, refresh, logout and cleanup.
 * Hold that order through page read and final authorization. No stale independent cache.
 * Return one coherent projection per logical owned session, filtered at exactly observedAt,
 * sorted by startedAt then exact ASCII id, strictly after exclusiveAfter; at most limit rows.
 * limit is pageSize+1 <=1001. Return the first matching rows, including a lookahead if present.
 * Bound storage work, lock/pool waits and execution by tx.budget; no scan-all Java fallback.
 * No writes, credential access, cleanup or independent transaction. No physical certification
 * follows from implementing this Java interface. Adapter index/locking/multinode evidence is C29.
 */
public interface SessionCatalogStore {
    List<SessionCatalogRecord> read(AuthTransaction tx, AccountIssueLease lease,
            SessionCatalogFilter filter, Optional<SessionCatalogPosition> exclusiveAfter,
            int limit, Instant observedAt);
}
