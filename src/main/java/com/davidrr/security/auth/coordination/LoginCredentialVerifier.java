package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.AuthOperationBudget;
import com.davidrr.security.auth.transaction.CredentialIssueProof;

/** Verifies material and revision coherently within the shared budget, before taking account locks.
 * Wrong credentials are state rejection; provider failures are technical. Never retain caller C.
 * Verifier and binding must share the actual private proof registry, not merely a context name.
 * If verify fails before returning an Attempt, its owner retires any created proof and temporaries.
 */
public interface LoginCredentialVerifier<C> {
    Attempt verify(C credentials, AuthOperationBudget budget);

    /** Owner-held cancellation capability; neither transport data nor a public proof factory. */
    interface Attempt extends AutoCloseable {
        /** Same genuine proof while open; fixed diagnostic after close. Captured references must
         * also fail binding.identity/requireCurrent and issuer validation after retirement.
         */
        CredentialIssueProof proof();

        /** Locally and irrevocably retires the SAME registry entry consulted by binding, including
         * AVAILABLE without a lease/UoW or remaining budget. Idempotent, nonthrowing, thread-visible;
         * cleanup from another thread grants no cross-thread use. Retirement survives rollback.
         * Closing BOUND invalidates further validation, without independently committing/rolling
         * back business state. Normally close only after committed has finished. A wrapper flag
         * alone is insufficient. Real owner retirement requires the later P01-P08 adapter TCK.
         */
        @Override void close();
    }
}
