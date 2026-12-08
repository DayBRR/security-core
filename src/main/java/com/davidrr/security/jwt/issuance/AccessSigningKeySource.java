package com.davidrr.security.jwt.issuance;

import com.davidrr.security.auth.transaction.AuthOperationBudget;

/** Trusted local, bounded selection of one atomic version; no provisioning under account locks.
 * No active key returns null; known unavailability throws KEY_UNAVAILABLE. Never retry implicitly.
 * Supply immutable material for the configured authority. Never reuse a key id for different bytes;
 * an absent id requires an explicitly configured verification key, not key-ring probing. Install
 * verification material before activation. Retention/retirement must cover in-flight preparation
 * and publication; this SPI alone cannot revoke an already copied signing key instantaneously.
 */
public interface AccessSigningKeySource {
    SigningMaterial current(AuthOperationBudget budget);
}
