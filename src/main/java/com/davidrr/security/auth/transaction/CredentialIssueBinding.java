package com.davidrr.security.auth.transaction;

import com.davidrr.security.account.SecurityIdentity;

/** Consumer credential-provider binding, with no universal proof constructor.
 * Validate origin/attempt/thread/lifecycle, then budget, then material/revision/credential validity.
 * Foreign or reused proof is INVALID_CAPABILITY; genuine obsolete/expired credentials are state
 * rejection. Never relabel an old proof with a new revision. Revalidation in its bound unit is legal.
 */
public interface CredentialIssueBinding {
    /** Non-authorizing hint, only while the genuine attempt is available or its bound unit active. */
    SecurityIdentity identity(CredentialIssueProof proof);
    void requireCurrent(AuthTransaction tx, AccountIssueLease lease, CredentialIssueProof proof);
}
