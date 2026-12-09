package com.davidrr.security.auth.coordination;

import java.time.Instant;
import java.util.Arrays;

/** Explicit trusted-boundary access only, never automatic transport serialization. Caller clears
 * refresh copies and closes this object. JWT String references are dropped, not physically erased.
 */
public final class AuthorizedCredentials implements AutoCloseable {
    private String access;
    private char[] refresh;
    private final Instant accessExpiry, refreshExpiry;

    AuthorizedCredentials(String accessToken, char[] refreshToken,
            Instant accessExpiresAt, Instant refreshExpiresAt) {
        if (accessToken == null || accessToken.isBlank() || refreshToken == null
                || refreshToken.length != 43 || accessExpiresAt == null || refreshExpiresAt == null)
            throw new IllegalArgumentException("Invalid authorized credentials");
        for (int i = 0; i < refreshToken.length; i++) {
            char ch = refreshToken[i];
            if (!(ch >= 'A' && ch <= 'Z' || ch >= 'a' && ch <= 'z'
                    || ch >= '0' && ch <= '9' || ch == '-' || ch == '_'))
                throw new IllegalArgumentException("Invalid authorized credentials");
        }
        // 32 bytes encode to 43 base64url characters; the final two bits must be zero.
        if ("AEIMQUYcgkosw048".indexOf(refreshToken[42]) < 0)
            throw new IllegalArgumentException("Invalid authorized credentials");
        access = accessToken; refresh = refreshToken.clone();
        accessExpiry = accessExpiresAt; refreshExpiry = refreshExpiresAt;
    }

    public synchronized String accessToken() { requireOpen(); return access; }
    public synchronized char[] refreshToken() { requireOpen(); return refresh.clone(); }
    public synchronized Instant accessExpiresAt() { requireOpen(); return accessExpiry; }
    public synchronized Instant refreshExpiresAt() { requireOpen(); return refreshExpiry; }
    @Override public synchronized void close() {
        if (refresh != null) { Arrays.fill(refresh, '\0'); refresh = null; access = null; }
    }
    private void requireOpen() {
        if (refresh == null) throw new IllegalStateException("Authorized credentials closed");
    }
    @Override public String toString() { return "AuthorizedCredentials[REDACTED]"; }
}
