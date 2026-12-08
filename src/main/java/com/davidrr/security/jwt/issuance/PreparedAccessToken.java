package com.davidrr.security.jwt.issuance;

import java.time.Instant;

/** Internal secret, NOT proof of commit or permission to publish. Trusted callers must retain it
 * inside the transition and discard it on rollback/unknown. 04C owns final publication checks.
 */
public final class PreparedAccessToken {
    private final String compactToken;
    private final Instant issuedAt, expiresAt;
    PreparedAccessToken(String compactToken, Instant issuedAt, Instant expiresAt) {
        if (compactToken == null || compactToken.length() > 8192
                || !compactToken.matches("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]{43}")
                || issuedAt == null || expiresAt == null || !expiresAt.isAfter(issuedAt)
                || issuedAt.getEpochSecond() < 0 || expiresAt.getEpochSecond() > 253402300799L
                || issuedAt.getNano() != 0 || expiresAt.getNano() != 0)
            throw new IllegalArgumentException("Invalid prepared access token");
        this.compactToken = compactToken; this.issuedAt = issuedAt; this.expiresAt = expiresAt;
    }
    public String compactToken() { return compactToken; }
    public Instant issuedAt() { return issuedAt; }
    public Instant expiresAt() { return expiresAt; }
    @Override public String toString() { return "PreparedAccessToken[REDACTED]"; }
}
