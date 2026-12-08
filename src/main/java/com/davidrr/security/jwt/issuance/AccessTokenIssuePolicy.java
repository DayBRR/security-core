package com.davidrr.security.jwt.issuance;

import com.davidrr.security.jwt.authoritative.JwtVerificationPolicy;
import java.time.Duration;
import java.util.Set;

/** Explicit composition, with no consumer defaults or request-controlled destinations. */
public record AccessTokenIssuePolicy(JwtVerificationPolicy verification, String audience,
        Set<String> acceptedNamespaces, Set<String> acceptedRevisionSchemes, Duration accessTtl) {
    public AccessTokenIssuePolicy {
        if (verification == null || audience == null || acceptedNamespaces == null
                || acceptedRevisionSchemes == null || accessTtl == null
                || acceptedNamespaces.stream().anyMatch(n -> n == null || !n.matches("[A-Za-z0-9._:-]{1,128}"))
                || acceptedRevisionSchemes.stream().anyMatch(s -> s == null)
                || !verification.audiences().contains(audience) || acceptedNamespaces.isEmpty()
                || acceptedRevisionSchemes.isEmpty()
                || !Set.of("counter-v1", "generation-v1").containsAll(acceptedRevisionSchemes)
                || accessTtl.isNegative() || accessTtl.isZero() || accessTtl.getNano() != 0
                || accessTtl.compareTo(verification.maxTokenLifetime()) > 0)
            throw new IllegalArgumentException("Invalid access issue policy");
        acceptedNamespaces = Set.copyOf(acceptedNamespaces);
        acceptedRevisionSchemes = Set.copyOf(acceptedRevisionSchemes);
    }
    @Override public String toString() { return "AccessTokenIssuePolicy[REDACTED]"; }
}
