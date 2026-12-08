package com.davidrr.security.jwt.issuance;

public enum AccessTokenIssueFailure {
    KEY_UNAVAILABLE, INVALID_SIGNING_MATERIAL, SIGNING_FAILED,
    PROFILE_VIOLATION, INVALID_TIME, TOKEN_EXPIRED
}
