package com.davidrr.security.auth.transaction;

import java.time.Instant;

/** Internal input with wall time sampled after locks; never accept client-supplied timestamps. */
public record RotationCommand(RefreshDigest current, RefreshDigest successor, Instant now, Instant successorExpiresAt) {
    public RotationCommand {
        if (current == null || successor == null || now == null || successorExpiresAt == null
                || current.equals(successor) || !now.isBefore(successorExpiresAt))
            throw new IllegalArgumentException("Invalid rotation command");
    }
    @Override public String toString() { return "RotationCommand[REDACTED]"; }
}
