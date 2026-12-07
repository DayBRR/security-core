package com.davidrr.security.auth.transaction;

import com.davidrr.security.account.SecurityRevision;

/** Advances within the same commit authority and account order; never commits independently.
 * Exact scheme/value equality, canonical representation and no reuse across any historical value,
 * including reactivation, recreation and restore. Overflow must fail before wrap. Production scheme
 * selection and recovery are adapter obligations, not supplied by this SPI. Does not close sessions.
 * Requires a valid active lease, not account admission; disabled accounts may be advanced too.
 * The coordinator must separately authorize the actor/transition; a lease is not user authorization.
 */
public interface AccountRevisionWriter {
    SecurityRevision advance(AuthTransaction tx, AccountIssueLease lease, AccountInvalidationCause cause);
}
