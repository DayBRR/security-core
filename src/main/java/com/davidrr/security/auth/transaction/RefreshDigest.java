package com.davidrr.security.auth.transaction;

/** Internal canonical SHA-256 hexadecimal digest; never a clear refresh secret or audit id. */
public record RefreshDigest(String value) {
    public RefreshDigest {
        if (value == null || !value.matches("[0-9a-f]{64}"))
            throw new IllegalArgumentException("Invalid refresh digest");
    }
    @Override public String toString() { return "RefreshDigest[REDACTED]"; }
}
