package com.davidrr.security.jwt.authoritative;

import java.time.Duration;
import java.util.Objects;
import java.util.Set;

public record AccessV2VerificationPolicy(String securityContextId, String issuer, Set<String> audiences,
                                    Set<String> algorithms, Duration clockSkew, Duration maxTokenLifetime,
                                    JwtReadLimits readLimits) {
    public AccessV2VerificationPolicy {
        if (!validContext(securityContextId)
                || issuer == null || issuer.isBlank() || issuer.length() > 1024
                || issuer.chars().anyMatch(Character::isISOControl)) throw new IllegalArgumentException("Invalid JWT context");
        if(audiences==null || algorithms==null) throw new IllegalArgumentException("Invalid access-v2 destinations");
        audiences = Set.copyOf(audiences); algorithms = Set.copyOf(algorithms);
        if (audiences.isEmpty() || audiences.stream().anyMatch(a -> a.isBlank() || a.length() > 1024
                || a.chars().anyMatch(Character::isISOControl)) || !algorithms.equals(Set.of("HS256"))) {
            throw new IllegalArgumentException("Invalid access-v2 destination or algorithm");
        }
        Objects.requireNonNull(clockSkew); Objects.requireNonNull(maxTokenLifetime); Objects.requireNonNull(readLimits);
        if (clockSkew.isNegative() || clockSkew.compareTo(Duration.ofSeconds(60)) > 0
                || maxTokenLifetime.isNegative() || maxTokenLifetime.isZero()
                || maxTokenLifetime.compareTo(Duration.ofSeconds(253402300799L)) > 0) throw new IllegalArgumentException("Invalid JWT time policy");
    }
    /** Exact Unicode identity: no normalization, trimming or case folding. */
    static boolean validContext(String value) {
        if(value==null || value.isEmpty() || value.length()>128) return false;
        int first=value.codePointAt(0),last=value.codePointBefore(value.length());
        if(Character.isWhitespace(first)||Character.isSpaceChar(first)||Character.isWhitespace(last)||Character.isSpaceChar(last)) return false;
        for(int p=0;p<value.length();p++) {
            char ch=value.charAt(p);
            if(Character.isISOControl(ch)||Character.isLowSurrogate(ch)) return false;
            if(Character.isHighSurrogate(ch) && (++p==value.length() || !Character.isLowSurrogate(value.charAt(p)))) return false;
        }
        return true;
    }
    @Override public String toString() { return "AccessV2VerificationPolicy[REDACTED]"; }
}
