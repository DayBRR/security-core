package com.davidrr.security.auth.lifecycle;

import java.security.SecureRandom;
import java.util.HexFormat;

/** Non-secret opaque 256-bit operation identity. Generate once, persist at caller, reuse only for
 * the exact same command. A string's shape cannot prove entropy; external generators are trusted.
 * Never derive from username, session ID, time or credentials. Journal uniqueness is durable.
 */
public record OperationId(String value) {
    public OperationId {
        if (value == null || !value.matches("[0-9a-f]{64}")) throw LifecycleChecks.invalid();
    }
    public static OperationId random() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return new OperationId(HexFormat.of().formatHex(bytes));
    }
    @Override public String toString() { return "OperationId[REDACTED]"; }
}
