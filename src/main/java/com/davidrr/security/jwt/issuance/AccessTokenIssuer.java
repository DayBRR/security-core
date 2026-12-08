package com.davidrr.security.jwt.issuance;

import com.davidrr.security.auth.transaction.*;

/** Prepares internal access-v1 results; never commits, consumes refresh or publishes. */
public interface AccessTokenIssuer {
    PreparedAccessToken prepareLogin(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof);
    PreparedAccessToken prepareRefresh(AuthTransaction tx, AccountIssueLease lease, RefreshDigest presented);
}
