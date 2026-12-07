package com.davidrr.security.auth.transaction;

/** Opaque single-attempt proof of coherently verified material and revision, never a snapshot or
 * UserDetails converted into authority. AVAILABLE -> BOUND to one unit -> RETIRED at every exit,
 * including rollback and unknown commit. Implementations redact and never expose credential data.
 */
public interface CredentialIssueProof {}
