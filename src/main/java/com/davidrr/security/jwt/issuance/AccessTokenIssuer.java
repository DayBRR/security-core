package com.davidrr.security.jwt.issuance;

import com.davidrr.security.auth.transaction.*;

/** Prepares internal access tokens under the strict profile explicitly selected by composition.
 * StrictAccessTokenIssuer remains access-v1; StrictAccessV2TokenIssuer pins access-v2.
 * No profile autodetection, implicit fallback, commit, refresh consumption or publication. */
public interface AccessTokenIssuer {
    PreparedAccessToken prepareLogin(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof);
    PreparedAccessToken prepareRefresh(AuthTransaction tx, AccountIssueLease lease, RefreshDigest presented);
}
