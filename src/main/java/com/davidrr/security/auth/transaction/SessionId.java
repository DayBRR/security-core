package com.davidrr.security.auth.transaction;

/** Stable logical session identity. Adapter generates unpredictable, persistently unique new ids. */
public record SessionId(String value) {
    public SessionId {
        if (value == null || !value.matches("[A-Za-z0-9._:-]{1,256}"))
            throw new IllegalArgumentException("Invalid session id");
    }
    @Override public String toString() { return "SessionId[REDACTED]"; }
}
