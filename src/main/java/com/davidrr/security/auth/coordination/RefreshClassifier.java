package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.*;
import com.davidrr.security.auth.transaction.extension.SessionLifetimeView;
import java.time.*;

/** Factual classification under a valid lease; never grants authority or performs writes. */
final class RefreshClassifier {
    enum Kind { ACTIVE, EXPIRED, REVOKED, REUSED, REPLAY }
    private RefreshClassifier() {}
    static boolean canonical(char[] value) {
        if (value == null || value.length != 43) return false;
        for (char c : value) if (!(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
                || c >= '0' && c <= '9' || c == '-' || c == '_')) return false;
        // 32 bytes leave two zero residual bits in the last base64 sextet.
        return "AEIMQUYcgkosw048".indexOf(value[42]) >= 0;
    }
    static Kind classify(RefreshTokenView token, SessionLifetimeView lifetime, Instant now, Duration window) {
        if (!token.owner().equals(lifetime.owner()) || token.expiresAt().isAfter(lifetime.absoluteExpiresAt())
                || !lifetime.startedAt().isBefore(token.expiresAt()))
            throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
        if (now.isBefore(lifetime.startedAt())) throw new DateTimeException("Invalid authentication time");
        if (token.state() == RefreshTokenState.ROTATED) {
            Instant rotated = token.rotatedAt().orElseThrow();
            if (rotated.isBefore(lifetime.startedAt()) || now.isBefore(rotated))
                throw new DateTimeException("Invalid authentication time");
            if (token.replayRecorded()) return Kind.REUSED;
            if (!now.isBefore(token.expiresAt())) return Kind.EXPIRED;
            Instant end = rotated.plus(window); // checked even when expiresAt is earlier
            return now.isBefore(end) ? Kind.REPLAY : Kind.REUSED;
        }
        if (!now.isBefore(token.expiresAt())) return Kind.EXPIRED;
        return switch (token.state()) {
            case EXPIRED -> Kind.EXPIRED;
            case REVOKED -> Kind.REVOKED;
            case ACTIVE -> !now.isBefore(lifetime.absoluteExpiresAt()) ? Kind.EXPIRED : Kind.ACTIVE;
            default -> throw new AuthTransitionException(AuthTransitionFailure.INTEGRITY_FAILURE);
        };
    }
}
