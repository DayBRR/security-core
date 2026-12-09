package com.davidrr.security.auth.coordination;

import com.davidrr.security.auth.transaction.AuthOperationBudget;
import com.davidrr.security.auth.transaction.RefreshDigest;

/** Trusted refresh-v1 provider: independent 32-byte CSPRNG samples, canonical 43-char base64url,
 * contextual SHA-256. No legacy fallback, storage, logging or transport serialization. Correct
 * shape does not establish entropy; custom providers need review and coordinator output checks.
 */
public interface RefreshSecrets {
    Secret generate(AuthOperationBudget budget);
    RefreshDigest digest(char[] canonicalSecret, AuthOperationBudget budget);

    interface Secret extends AutoCloseable {
        /** Independent copy for a trusted boundary; caller owns and clears it. Fails after close. */
        char[] copy();
        /** Idempotent best-effort clearing of owned buffers. Never clears copies owned by callers. */
        @Override void close();
    }
}
