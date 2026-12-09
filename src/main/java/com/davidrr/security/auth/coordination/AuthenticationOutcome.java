package com.davidrr.security.auth.coordination;

import java.util.Optional;

/** Trusted operational result, not a transferable certificate of commit. No public factory.
 * Failures contain neither prepared secrets nor original causes. Only the future post-ACK gate
 * may construct AUTHORIZED; possessing the package-private constructor is not commit evidence.
 */
public final class AuthenticationOutcome {
    public enum Status {
        AUTHORIZED, DENIED_NO_WRITES, DENIED_EFFECTS_CONFIRMED,
        ROLLBACK_CONFIRMED, COMMIT_UNKNOWN, FAILED_BEFORE_COMMIT,
        FAILED_AFTER_COMMIT, PREPARED_EXPIRED_AFTER_COMMIT
    }
    public enum Reason {
        NONE, CREDENTIALS_REJECTED, REFRESH_INVALID, REFRESH_EXPIRED,
        REFRESH_REVOKED, REFRESH_REUSED, ACCOUNT_STATE_REJECTED,
        BUDGET_EXHAUSTED, DEPENDENCY_UNAVAILABLE, INVALID_CAPABILITY,
        INCOMPATIBLE_TRANSACTION, INTEGRITY_FAILURE, KEY_UNAVAILABLE,
        SIGNING_FAILURE, INVALID_TIME, TOKEN_EXPIRED, UNEXPECTED
    }

    private final Status status;
    private final Reason reason;
    private final AuthorizedCredentials credentials;

    AuthenticationOutcome(Status status, Reason reason, AuthorizedCredentials credentials) {
        if (status == null || reason == null || !coherent(status, reason, credentials))
            throw new IllegalArgumentException("Invalid authentication outcome");
        this.status = status; this.reason = reason; this.credentials = credentials;
    }

    private static boolean coherent(Status status, Reason reason, AuthorizedCredentials credentials) {
        if (status == Status.AUTHORIZED) return reason == Reason.NONE && credentials != null;
        if (credentials != null || reason == Reason.NONE) return false;
        boolean rejection = switch (reason) {
            case CREDENTIALS_REJECTED, REFRESH_INVALID, REFRESH_EXPIRED, REFRESH_REVOKED,
                    REFRESH_REUSED, ACCOUNT_STATE_REJECTED -> true;
            default -> false;
        };
        return switch (status) {
            case DENIED_NO_WRITES -> rejection;
            case DENIED_EFFECTS_CONFIRMED -> reason == Reason.REFRESH_REUSED;
            case PREPARED_EXPIRED_AFTER_COMMIT -> reason == Reason.TOKEN_EXPIRED
                    || reason == Reason.REFRESH_EXPIRED;
            default -> !rejection;
        };
    }

    public Status status() { return status; }
    public Reason reason() { return reason; }
    public Optional<AuthorizedCredentials> credentials() { return Optional.ofNullable(credentials); }
    @Override public String toString() { return "AuthenticationOutcome[REDACTED]"; }
}
