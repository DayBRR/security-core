package com.davidrr.security.auth.transaction;

import java.time.Instant;
import java.util.Optional;

/** Protected transactional primitives, with no independent commit, CRUD fallback or JWT generation.
 * Every protected operation validates tx/lease provenance, ownership, thread, lifecycle, budget and
 * fence before effects. Digest/id uniqueness, immutable owner, one current token and at most one
 * successor are mandatory. Reject cycles, branches, stale saves, upsert and resurrection as integrity
 * failures. Preserve ROTATED/EXPIRED/REVOKED tombstones, timestamps, initial reasons and incidents
 * through closure and time passage. Backend constraints and all writers require adapter evidence.
 */
public interface AtomicRefreshSessionStore {
    /** Hint only; unknown is empty, duplicate/corrupt resolution is INTEGRITY_FAILURE. */
    Optional<RefreshOwner> locateOwner(RefreshDigest digest, AuthOperationBudget budget);
    /** Fresh non-mutating inspection; absent or foreign is empty. Lease need not be admitted. */
    Optional<RefreshTokenView> inspect(AuthTransaction tx, AccountIssueLease lease, RefreshDigest digest);
    /** Requires current admission/revision; creates a distinct stable logical session, never upserts. */
    SessionId create(AuthTransaction tx, AccountIssueLease lease, NewRefreshSession input);
    /** Atomically consumes ACTIVE and creates exactly one successor in the same session. Requires
     * admitted owner, matching revision, open session and expiresAt > now; otherwise NOT_CURRENT.
     * Duplicate successor is an integrity failure. TTL is used exactly as supplied.
     */
    ConsumeResult consumeAndCreate(AuthTransaction tx, AccountIssueLease lease, RotationCommand command);
    /** Requires owned ROTATED evidence. True once per consumed credential, false even on duplicate
     * in the same unit. No window classification. ACCOUNT composition must include global closure,
     * revision advance and mandatory evidence in this same unit before confirming a denial.
     */
    boolean recordReplayOnce(AuthTransaction tx, AccountIssueLease lease, RefreshDigest consumed, Instant now);
    /** Closes all account sessions/successors, idempotently; does not advance revision. */
    void revokeAll(AuthTransaction tx, AccountIssueLease lease, SessionCloseReason reason, Instant now);
    /** Requires separately authorized actor in coordinator. Own existing (even closed) is true;
     * absent/foreign false. Closes full lineage without changing previous terminal reasons.
     */
    boolean revokeOwnedSession(AuthTransaction tx, AccountIssueLease lease, SessionId target,
                               SessionCloseReason reason, Instant now);
}
