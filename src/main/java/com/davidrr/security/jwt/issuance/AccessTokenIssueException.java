package com.davidrr.security.jwt.issuance;

/** Fixed diagnostics without external input or causes. */
public final class AccessTokenIssueException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    private final AccessTokenIssueFailure failure;
    public AccessTokenIssueException(AccessTokenIssueFailure failure) {
        super("Access token preparation failed", null, false, true);
        if (failure == null) throw new IllegalArgumentException("Invalid issue failure");
        this.failure = failure;
    }
    public AccessTokenIssueFailure failure() { return failure; }
}
