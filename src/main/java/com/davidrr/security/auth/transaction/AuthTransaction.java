package com.davidrr.security.auth.transaction;

/** Adapter-owned capability bound to one active callback, resource, context and owner thread.
 * All ports validate provenance and lifecycle before budget and fence checks. Retired at every exit.
 */
public interface AuthTransaction {
    String securityContextId();
    AuthOperationBudget budget();
}
