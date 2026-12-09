package com.davidrr.security.auth.coordination;

/** Synchronous trusted facade. Implementations publish credentials only after confirmed commit
 * and final budget, wall-clock, expiry and immutable session-limit checks. No transport contract.
 */
public interface TransactionalAuthentication<C> {
    AuthenticationOutcome login(C credentials);
    AuthenticationOutcome refresh(char[] presentedRefresh);
}
