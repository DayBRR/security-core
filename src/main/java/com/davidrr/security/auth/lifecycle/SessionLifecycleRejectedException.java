package com.davidrr.security.auth.lifecycle;

/** Fixed diagnostic, no input/cause. OPERATION_CONFLICT must not disclose any other receipt or
 * owner; transport mapping may coarsen it. Technical transaction failures use AuthTransitionException.
 */
public final class SessionLifecycleRejectedException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public enum Reason { AUTHORITY_REJECTED, OPERATION_CONFLICT }
    private final Reason reason;
    public SessionLifecycleRejectedException(Reason reason) {
        super("Session lifecycle request rejected");
        if (reason == null) throw LifecycleChecks.invalid();
        this.reason = reason;
    }
    public Reason reason() { return reason; }
}
