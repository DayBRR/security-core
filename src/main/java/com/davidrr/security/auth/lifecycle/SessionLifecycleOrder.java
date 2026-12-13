package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.auth.transaction.*;

/** Establishes the physical commit/order precondition needed to resolve an absent receipt safely.
 * This is a trusted adapter SPI, NOT a boolean configuration flag or commit/ACK certificate.
 * Validate genuine tx/lease, context, owner, thread, budget and fence before effects. Confirm that
 * sessions, revision, journal and this port participate in the same effective UoW commit authority.
 * Hold account ordering and durable operation-ID exclusion until the unit's destination is settled,
 * including competing accounts/contexts sharing the journal resource. All writers must participate.
 * A prior uncertain unit must be resolved or irrevocably fenced: it cannot commit independently
 * after this method grants order, even after disconnect, timeout, restart or on another node.
 * Java identity, matching context strings or a local lock alone cannot establish that guarantee.
 */
public interface SessionLifecycleOrder {
    /** True only after establishing the above exclusion, before journal lookup or business writes.
     * False means exclusion cannot be established: the coordinator aborts its read-only callback
     * and returns COMMIT_UNKNOWN for the requested operation even if that empty unit rolls back.
     * False is an uncertainty fact, not a subordinate exception asserting a commit destination.
     * No business writes on false. Ports must not throw COMMIT_UNKNOWN/ROLLBACK_CONFIRMED to
     * impersonate the UoW. Adapter certification of physical authority remains required (C29).
     */
    boolean establish(AuthTransaction tx, AccountIssueLease lease, SessionLifecycleCommand command);
}
