package com.davidrr.security.auth.lifecycle;
/** Sanitized failure, without causes, identifiers, cursor contents or partial results. */
public final class SessionCatalogException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public enum Reason { DENIED, INVALID_CURSOR, INVALID_CAPABILITY, INVALID_RESULT,
        UNAVAILABLE, TIMEOUT, CANCELLED, INVALID_TIME, COMMIT_UNKNOWN, ROLLBACK_CONFIRMED,
        FAILED_AFTER_READ }
    private final Reason reason;
    public SessionCatalogException(Reason reason) {
        super("Session catalog unavailable",null,false,false);
        if (reason == null) throw LifecycleChecks.invalid();
        this.reason = reason;
    }
    public Reason reason() { return reason; }
}
