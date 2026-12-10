package com.davidrr.security.auth.lifecycle;

/** Opaque adapter-issued attempt, not a DTO, JWT, lease or caller-constructed permission.
 * AVAILABLE -> BOUND to one unit -> RETIRED on every exit (commit, rollback, UNKNOWN, cancellation).
 * close is idempotent and retires the actual underlying authority, not merely a wrapper. The issuer
 * must support cancellation before binding. Retired/foreign/cross-thread authority is invalid.
 * A new authorized attempt is required to resolve an earlier operation; no revival after logout.
 */
public interface SessionLifecycleAuthority extends AutoCloseable {
    @Override void close();
}
