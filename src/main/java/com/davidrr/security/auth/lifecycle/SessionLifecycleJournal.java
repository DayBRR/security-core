package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.auth.transaction.*;
import java.util.Optional;

/** Durable receipt AND mandatory evidence, sharing effective commit authority with account revision
 * and all refresh/session state. No in-memory-only dedup, no independent transaction/remote sink.
 * Validate tx/lease provenance, lifecycle, owner, context and thread, then budget/fence before I/O.
 * Within a backing journal resource OperationId is unique across owners/contexts/commands; separate
 * physical resources cannot promise global uniqueness. Persist and compare the entire command, not
 * a hash-only approximation. A conflict reveals no foreign receipt. A constraint must prevent races
 * across processes; account locks alone do not protect cross-account ID collisions.
 * Retain original binding/result permanently unless an approved equivalent archive prevents reuse.
 */
public interface SessionLifecycleJournal {
    /** Fresh protected read, including writes in this unit. Empty means no receipt, not rollback or
     * permission to retry UNKNOWN. Exact match returns the immutable original; any reused ID with
     * a different command throws OPERATION_CONFLICT. Never return another owner's receipt.
     */
    Optional<SessionLifecycleReceipt> find(AuthTransaction tx, AccountIssueLease lease,
                                         SessionLifecycleCommand command);
    /** Insert once, no upsert. Receipt represents already composed closure (+ revision for global).
     * Also records mandatory evidence with the authorized self actor (= owner), operation and time.
     * Duplicate append is INTEGRITY_FAILURE, even if equal; repeats use find and write nothing.
     * All effects roll back together. Return creates no ACK and authorizes no public success.
     */
    void append(AuthTransaction tx, AccountIssueLease lease, SessionLifecycleReceipt receipt);
}
