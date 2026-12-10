package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.*;

/** Trusted issuer binding. Validate genuine origin, attempt, lifecycle, owner thread and transaction
 * provenance BEFORE budget/fence and current authorization. Fake, foreign, retired or crossed
 * capabilities fail AuthTransitionException(INVALID_CAPABILITY); genuine expired/cancelled
 * permissions fail SessionLifecycleRejectedException(AUTHORITY_REJECTED). close still retires.
 * No admitted-account requirement is implied: a separately valid own-session authority may close
 * sessions of a disabled account. No delegated/admin permission is accepted in this phase.
 */
public interface SessionLifecycleAuthorityBinding {
    /** Non-authorizing owner hint. Never use command.owner or a username as authority. */
    SecurityIdentity ownerHint(SessionLifecycleAuthority authority, AuthOperationBudget budget);
    /** Binds once to the active unit; repeated checks inside that same unit are legal.
     * Validate lease/resource/context/owner/thread/fence, reread current authorization and revoke
     * state, and return coherent immutable facts. Revalidate before effects/final callback return.
     * If present, currentSession must be proven to belong to the authorized owner in this context,
     * using trusted issuer/backend linkage, never a caller ID or an access JWT alone.
     * Facts alone do not prove provenance: callers must use this binding and requirePermits.
     */
    SessionAuthorization requireCurrent(AuthTransaction tx, AccountIssueLease lease,
                                        SessionLifecycleAuthority authority);
}
