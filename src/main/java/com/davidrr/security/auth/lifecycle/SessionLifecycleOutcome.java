package com.davidrr.security.auth.lifecycle;

/** Safe public operational result: no secrets, identities, target existence, receipt or causes.
 * Only the future coordinator in this package constructs it, after observing its own UoW result.
 * Neither package access nor an internally durable receipt proves an ACK.
 */
public final class SessionLifecycleOutcome {
    public enum Status { CONFIRMED, DENIED, ROLLBACK_CONFIRMED, COMMIT_UNKNOWN,
                         FAILED_BEFORE_COMMIT, FAILED_AFTER_COMMIT }
    public enum Reason { NONE, AUTHORITY_REJECTED, OPERATION_CONFLICT, BUDGET_EXHAUSTED,
                         INVALID_CAPABILITY, INCOMPATIBLE_TRANSACTION, DEPENDENCY_UNAVAILABLE,
                         INTEGRITY_FAILURE, INVALID_TIME, CANCELLED, UNEXPECTED }
    private final Status status;
    private final Reason reason;
    SessionLifecycleOutcome(Status status, Reason reason) {
        if (status == null || reason == null || (status == Status.CONFIRMED) != (reason == Reason.NONE))
            throw LifecycleChecks.invalid();
        boolean denial = reason == Reason.AUTHORITY_REJECTED || reason == Reason.OPERATION_CONFLICT;
        if ((status == Status.DENIED && !denial)
                || (denial && status != Status.DENIED && status != Status.ROLLBACK_CONFIRMED))
            throw LifecycleChecks.invalid();
        this.status = status;
        this.reason = reason;
    }
    public Status status() { return status; }
    public Reason reason() { return reason; }
    @Override public String toString() { return "SessionLifecycleOutcome[REDACTED]"; }
}
