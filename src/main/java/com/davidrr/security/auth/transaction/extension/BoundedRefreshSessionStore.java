package com.davidrr.security.auth.transaction.extension;

import com.davidrr.security.auth.transaction.*;
import java.time.Instant;
import java.util.Optional;

/** Companion SPI, not an optional mode or replacement of AtomicRefreshSessionStore. Both ports
 * must share one effective commit authority for context/resource/UoW/lease/owner/revision/digest
 * and session. No separate lifetime-map commit, default methods or legacy CRUD fallback.
 *
 * Every operation validates provenance, thread, lifecycle, ownership, then budget and fence before
 * effects. Use the common account -> sessions in stable order -> tokens/incidents lock order.
 * Preserve exact revision equality, digest/id uniqueness, one current token/one successor,
 * no cycles/branches/upsert/resurrection, tombstones, first reasons and replay deduplication.
 *
 * Implementers must prevent ALL legacy/direct/admin/cleanup/import/old-node writers from bypassing
 * the bounded domain; the historic store's supplied-TTL semantics are unchanged. No such isolation
 * is implied by implementing the two Java interfaces. Later integration TCK/backend evidence must
 * prove atomic rollback/UNKNOWN, independent fresh observation, cross-context rejection, races,
 * uniqueness and writer isolation. This phase provides no production adapter or certification.
 */
public interface BoundedRefreshSessionStore {
    /** Requires current admitted owner/revision. Create a new stable SessionId, initial credential
     * and immutable lifetime together. startedAt=initial.createdAt and
     * startedAt < initial.expiresAt <= absoluteExpiresAt. Null/invalid input fails; never upsert.
     */
    SessionId createBounded(AuthTransaction tx, AccountIssueLease lease,
            NewRefreshSession initial, Instant absoluteExpiresAt);

    /** Fresh nonmutating protected lookup; absent/foreign is empty, not an unlimited lifetime.
     * A known bounded token missing its lifetime is INTEGRITY_FAILURE. Owner (including SessionId)
     * must match normal inspect under the same lease/resource, even for terminal credentials.
     */
    Optional<SessionLifetimeView> inspectLifetime(AuthTransaction tx,
            AccountIssueLease lease, RefreshDigest presented);

    /** All atomic-consume preconditions plus command.now < persisted absoluteExpiresAt.
     * At/after maximum: NOT_CURRENT without writes (temporal rejection takes precedence over
     * successor expiry validation). Before maximum, a requested successor expiry above maximum
     * is INTEGRITY_FAILURE before effects, never silently clipped. On success use the supplied expiry exactly,
     * preserve SessionId/startedAt/absoluteExpiresAt, and create exactly one successor. A later
     * policy change cannot reset/extend the persisted maximum. No independent commit or fallback.
     */
    ConsumeResult consumeAndCreateBounded(AuthTransaction tx,
            AccountIssueLease lease, RotationCommand command);
}
