package com.davidrr.security.jwt.issuance;

import com.davidrr.security.jwt.authoritative.AccessV2VerificationPolicy;
import java.time.Duration;
import java.util.Set;

/** Explicit composition, with no consumer defaults or request-controlled destinations. */
public record AccessV2TokenIssuePolicy(AccessV2VerificationPolicy verification, String audience,
        Set<String> acceptedNamespaces, Set<String> acceptedRevisionSchemes, Duration accessTtl) {
    public AccessV2TokenIssuePolicy {
        if (verification == null || audience == null || acceptedNamespaces == null
                || acceptedRevisionSchemes == null || accessTtl == null
                || acceptedNamespaces.stream().anyMatch(n -> n == null || !n.matches("[A-Za-z0-9._:-]{1,128}"))
                || acceptedRevisionSchemes.stream().anyMatch(s -> s == null)
                || !verification.audiences().contains(audience) || acceptedNamespaces.isEmpty()
                || acceptedRevisionSchemes.isEmpty()
                || !Set.of("counter-v1", "generation-v1").containsAll(acceptedRevisionSchemes)
                || accessTtl.isNegative() || accessTtl.isZero() || accessTtl.getNano() != 0
                || accessTtl.compareTo(verification.maxTokenLifetime()) > 0)
            throw new IllegalArgumentException("Invalid access-v2 issue policy");
        var limits=verification.readLimits();
        if(limits.maxJsonTokens()<26 || limits.maxNameChars()<24 || limits.maxStringChars()<Math.max(9,verification.securityContextId().length()))
            throw new IllegalArgumentException("Insufficient access-v2 emission limits");
        acceptedNamespaces = Set.copyOf(acceptedNamespaces);
        acceptedRevisionSchemes = Set.copyOf(acceptedRevisionSchemes);
    }
    @Override public String toString() { return "AccessV2TokenIssuePolicy[REDACTED]"; }
}
