package com.davidrr.security.auth.coordination;

import java.time.Duration;

/** Explicit consumer policy. Refresh TTL is renewable only within the persisted session maximum.
 * Access TTL belongs to AccessTokenIssuePolicy. No implied defaults or unlimited composition.
 * Instant additions still require checked arithmetic at the actual sampled wall time; even a
 * min(TTL expiry, absolute expiry) must not hide overflow in either addition.
 */
public record AuthenticationPolicy(String securityContextId, Duration operationTimeout,
        Duration refreshTtl, Duration sessionMaxLifetime, Duration replayWindow,
        Duration publicationMargin, ReplayPolicy replayPolicy) {
    public AuthenticationPolicy {
        try {
            if (!validContext(securityContextId) || !positive(operationTimeout)
                    || !positive(refreshTtl) || !positive(sessionMaxLifetime)
                    || !positive(replayWindow) || publicationMargin == null
                    || publicationMargin.isNegative() || replayPolicy != ReplayPolicy.ACCOUNT)
                throw new IllegalArgumentException();
            operationTimeout.toNanos();
            // Validate Duration arithmetic used by temporal composition, without imposing TTL/max
            // ordering: TTL shorter, equal to or longer than max are all legitimate policies.
            refreshTtl.plus(publicationMargin);
            sessionMaxLifetime.plus(publicationMargin);
            replayWindow.plus(publicationMargin);
        } catch (RuntimeException invalid) {
            throw new IllegalArgumentException("Invalid authentication policy");
        }
    }

    public enum ReplayPolicy { ACCOUNT }

    static boolean validContext(String value) {
        if (value == null || value.isBlank() || value.length() > 128) return false;
        for (int i = 0; i < value.length(); i++) {
            char ch = value.charAt(i);
            if (Character.isISOControl(ch) || Character.isLowSurrogate(ch)) return false;
            if (Character.isHighSurrogate(ch)
                    && (++i == value.length() || !Character.isLowSurrogate(value.charAt(i)))) return false;
        }
        return true;
    }

    private static boolean positive(Duration value) {
        return value != null && !value.isNegative() && !value.isZero();
    }

    @Override public String toString() { return "AuthenticationPolicy[REDACTED]"; }
}
