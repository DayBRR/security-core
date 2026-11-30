package com.davidrr.security.auth.transaction;

import com.davidrr.security.account.AccountSecuritySnapshot;
import com.davidrr.security.account.SecurityIdentity;

/** Establishes account order shared by ALL invalidating writers; rereads fresh state after waiting.
 * Fake, foreign, retired, cross-thread or stale-fence handles fail INVALID_CAPABILITY, even with
 * equal context strings. Valid exhausted handles fail BUDGET_EXHAUSTED before effects.
 */
public interface AccountIssueStatePort {
    /** Acquires account ordering authority then rereads. An existing account is eligible even when
     * not admitted; an absent account is AuthStateRejectedException. Transaction/context provenance,
     * ownership, thread, lifecycle, budget and fence checks remain independent of admission.
     * The lease authenticates no user and grants no user authorization. The coordinator must
     * separately authenticate/authorize the actor for administrative or incident transitions;
     * credential issuance also requires current credentials and admitted account state.
     */
    AccountIssueLease acquire(AuthTransaction tx, SecurityIdentity identity);
    /** Validates capability without requiring account admission, allowing separately authorized
     * invalidation, incident handling and administrative reactivation of existing accounts.
     */
    void requireActive(AuthTransaction tx, AccountIssueLease lease);
    /** Returns a coherent immutable admitted snapshot, including advances made in this unit. */
    AccountSecuritySnapshot requireCurrent(AuthTransaction tx, AccountIssueLease lease);
}
