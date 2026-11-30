package com.davidrr.security.auth.transaction;

/** Technical failure with fixed message and no input/cause constructor. Unknown commit outranks
 * the triggering failure when rollback cannot be demonstrated. No automatic retry is authorized.
 */
public final class AuthTransitionException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final AuthTransitionFailure failure;
    public AuthTransitionException(AuthTransitionFailure failure) {
        super("Authentication transition failed");
        if (failure == null) throw new IllegalArgumentException("Invalid transition failure");
        this.failure = failure;
    }
    public AuthTransitionFailure failure() { return failure; }
}
