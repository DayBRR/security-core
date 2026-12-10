package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityIdentity;
import com.davidrr.security.auth.transaction.SessionId;
import java.util.Optional;

/** Immutable untrusted request data, never authority. Operation encodes both action and scope.
 * CURRENT_SESSION requires an explicit target matching the trusted current-session binding.
 * ALL_SESSIONS includes access invalidation by global revision, even if no refresh is active.
 * Missing, foreign and already closed targets must not be distinguishable in public results.
 */
public record SessionLifecycleCommand(OperationId operationId, String securityContextId,
        SecurityIdentity owner, Operation operation, Optional<SessionId> target) {
    public enum Operation { CURRENT_SESSION, OWNED_SESSION, ALL_SESSIONS }
    public SessionLifecycleCommand {
        LifecycleChecks.text(securityContextId, 128);
        if (operationId == null || owner == null || operation == null || target == null
                || (operation == Operation.ALL_SESSIONS) == target.isPresent()) throw LifecycleChecks.invalid();
    }
    @Override public String toString() { return "SessionLifecycleCommand[REDACTED]"; }
}
