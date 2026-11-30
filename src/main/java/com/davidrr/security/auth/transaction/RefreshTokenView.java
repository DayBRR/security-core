package com.davidrr.security.auth.transaction;

import com.davidrr.security.account.SecurityRevision;
import java.time.Instant;
import java.util.Optional;

/** Immutable factual evidence, not permission to write or a complete session history.
 * closeReason is the credential's immutable REVOKED reason, not a later lineage close reason.
 * Twelve of 192 structural combinations are legal. ROTATED/open/recorded is internal transient
 * only: ACCOUNT confirmation additionally requires global closure and revision advance. That
 * aggregate invariant cannot be inferred by this constructor. No temporal replay classifier here.
 */
public record RefreshTokenView(RefreshOwner owner, SecurityRevision revision,
        RefreshTokenState state, Instant expiresAt, Optional<Instant> rotatedAt,
        Optional<SessionCloseReason> closeReason, boolean sessionClosed, boolean replayRecorded) {
    public RefreshTokenView {
        if (owner == null || revision == null || state == null || expiresAt == null
                || rotatedAt == null || closeReason == null) throw new IllegalArgumentException("Invalid refresh view");
        boolean valid = switch (state) {
            case ACTIVE -> rotatedAt.isEmpty() && closeReason.isEmpty() && !sessionClosed && !replayRecorded;
            case EXPIRED -> rotatedAt.isEmpty() && closeReason.isEmpty() && !replayRecorded;
            case REVOKED -> rotatedAt.isEmpty() && closeReason.isPresent() && sessionClosed && !replayRecorded;
            case ROTATED -> rotatedAt.isPresent() && closeReason.isEmpty();
        };
        if (!valid || (rotatedAt.isPresent() && !rotatedAt.get().isBefore(expiresAt)))
            throw new IllegalArgumentException("Invalid refresh view");
    }
    @Override public String toString() { return "RefreshTokenView[REDACTED]"; }
}
