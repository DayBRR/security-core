package com.davidrr.security.auth.transaction;

/** Genuine but obsolete/expired credential authority or non-admitted account. Fake/crossed/retired
 * capabilities instead fail INVALID_CAPABILITY. Replay denials with effects must be normal values.
 */
public final class AuthStateRejectedException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    public AuthStateRejectedException() { super("Authentication state rejected"); }
}
