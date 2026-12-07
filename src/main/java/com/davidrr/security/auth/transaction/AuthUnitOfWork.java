package com.davidrr.security.auth.transaction;

import java.util.function.Function;

/** Owns the single commit authority for account, sessions, tokens, incidents and mandatory evidence.
 * Reject every ambient transaction and nesting before invoking the callback. Invoke synchronously
 * once, without retry. Callback failure rolls back; preserve unexpected failures when rollback is
 * known. Report ROLLBACK_CONFIRMED only with evidence, otherwise COMMIT_UNKNOWN takes precedence.
 * Return only after confirmed commit. Every exit retires capabilities and bound credential proofs.
 * Trusted callbacks prepare internal results only: no HTTP, success events or secret logging.
 * Denials with durable effects are normal values, translated to public errors after confirmation.
 */
public interface AuthUnitOfWork {
    <T> T committed(AuthOperationBudget budget, Function<AuthTransaction, T> transition);
}
