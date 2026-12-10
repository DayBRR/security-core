package com.davidrr.security.auth.lifecycle;

import com.davidrr.security.account.SecurityRevision;
import java.time.Instant;
import java.util.Optional;

/** Internal factual evidence of a complete closure obligation, NOT commit/ACK authority.
 * The command binds operation ID, context, owner, action/scope and exact target. No existence bit:
 * a missing/foreign/already closed target has the same closure result and leaks no ownership.
 * Global revision is the value produced by THIS operation, not a demand to restore that revision
 * on repeat; later operations may have advanced further. Individual receipts have no revision.
 */
public record SessionLifecycleReceipt(SessionLifecycleCommand command, Result result,
        Instant recordedAt, Optional<SecurityRevision> resultingRevision) {
    public enum Result { CLOSURE_RECORDED }
    public SessionLifecycleReceipt {
        if (command == null || result == null || recordedAt == null || resultingRevision == null
                || (command.operation() == SessionLifecycleCommand.Operation.ALL_SESSIONS)
                    != resultingRevision.isPresent()) throw LifecycleChecks.invalid();
    }
    public void requireMatches(SessionLifecycleCommand repeated) {
        if (repeated == null) throw LifecycleChecks.invalid();
        if (!command.equals(repeated))
            throw new SessionLifecycleRejectedException(SessionLifecycleRejectedException.Reason.OPERATION_CONFLICT);
    }
    @Override public String toString() { return "SessionLifecycleReceipt[REDACTED]"; }
}
